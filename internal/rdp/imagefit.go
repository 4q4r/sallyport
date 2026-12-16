package rdp

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/color/palette"
	"image/draw"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math"

	"github.com/4q4r/sallyport/internal/contract"
)

// The reply image fitter keeps every inline reply inside the public response
// budget. The adapter measures the exact encoded result after dispatch and
// remains the authoritative bound; this backend target is deliberately
// conservative so the adapter never has to reject a reply the backend could
// have fitted itself.
const (
	// rdpDefaultMaxResponseBytes mirrors the configuration default, used only
	// when a Service is constructed without limits (tests, embedded callers).
	rdpDefaultMaxResponseBytes = 3 << 20

	// rdpImageEnvelopeReserve is the slack reserved out of the response budget
	// for everything that is not the base64 image payload: the JSON copy of the
	// projected reply, the structured projection, task metadata and JSON
	// punctuation. The largest observed caption is a 50-element snapshot list
	// of a few kilobytes, so 64 KiB keeps the target conservative.
	rdpImageEnvelopeReserve = 64 << 10

	// rdpImageFitFloorWidth and rdpImageQualityFloor declare the floor of the
	// fit loop. At the floor an image that still does not fit becomes the
	// canonical response_budget fault instead of an oversized reply.
	rdpImageFitFloorWidth = 320
	rdpImageQualityFloor  = 30

	// rdpImageFitSteps bounds the downscale / re-encode loop. Each step either
	// shrinks the target width or lowers the quality, so the loop is monotone.
	rdpImageFitSteps = 8
)

// fittedImage is one fitted image block: the bytes to deliver, the effective
// dimensions and whether the fitter had to touch the producer's encoding.
type fittedImage struct {
	Data      []byte
	MIME      string
	Width     int
	Height    int
	Scaled    bool
	Quality   int
	Reencoded bool
}

// imageByteBudget converts the public response budget into the encoded-byte
// budget of one image block. The single-copy wire shape carries exactly one
// base64 copy (4/3 of the binary size), so the binary budget is three quarters
// of the budget left after the envelope reserve, split across every image in
// the same reply.
func imageByteBudget(maxResponseBytes int64, images int) int {
	if images <= 0 {
		return 0
	}
	if maxResponseBytes <= 0 {
		maxResponseBytes = rdpDefaultMaxResponseBytes
	}
	remaining := maxResponseBytes - rdpImageEnvelopeReserve
	if remaining <= 0 {
		return 0
	}
	return int(remaining*3/4) / images
}

// fitInlineImage bounds one encoded image. An image that already fits is
// returned byte-for-byte untouched, so the requested quality and max_width are
// preserved whenever the producer's encoding is sufficient. Only an oversized
// image is decoded, downscaled and re-encoded in bounded steps down to the
// declared floor; at the floor the canonical response_budget fault is
// returned.
func fitInlineImage(data []byte, mime string, budget int) (fittedImage, error) {
	if budget > 0 && len(data) <= budget {
		fitted := fittedImage{Data: data, MIME: mime}
		if cfg, _, err := image.DecodeConfig(bytes.NewReader(data)); err == nil {
			fitted.Width, fitted.Height = cfg.Width, cfg.Height
		}
		return fitted, nil
	}
	switch mime {
	case "image/jpeg":
		return fitStillImage(data, mime, budget, encodeJPEG)
	case "image/png":
		return fitStillImage(data, mime, budget, encodePNG)
	case "image/gif":
		return fitGIFImage(data, budget)
	default:
		return fittedImage{}, &contract.Fault{Code: "response_budget"}
	}
}

func encodeJPEG(img image.Image, width, quality int) ([]byte, error) {
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, resizeToWidth(img, width), &jpeg.Options{Quality: quality}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodePNG(img image.Image, width, _ int) ([]byte, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, resizeToWidth(img, width)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fitStillImage fits one JPEG or PNG. The first step keeps the producer's
// geometry as close as possible and only the later steps trade quality for
// size; PNG ignores the quality knob and fits by downscaling alone.
func fitStillImage(data []byte, mime string, budget int, encode func(image.Image, int, int) ([]byte, error)) (fittedImage, error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return fittedImage{}, fmt.Errorf("rdp: decoding an inline %s image: %w", mime, err)
	}
	bounds := img.Bounds()
	width, height := bounds.Dx(), bounds.Dy()
	if width <= 0 || height <= 0 {
		return fittedImage{}, &contract.Fault{Code: "response_budget"}
	}
	floor := min(rdpImageFitFloorWidth, width)
	target, quality := width, 75
	var encoded []byte
	for step := 0; step < rdpImageFitSteps; step++ {
		if step == 0 {
			target = fitTargetWidth(width, len(data), budget)
		} else {
			target = fitTargetWidth(target, len(encoded), budget)
			quality = max(quality-15, rdpImageQualityFloor)
		}
		target = max(min(target, width), floor)
		encoded, err = encode(img, target, quality)
		if err != nil {
			return fittedImage{}, fmt.Errorf("rdp: re-encoding an inline %s image: %w", mime, err)
		}
		if len(encoded) <= budget {
			return fittedImage{
				Data:      encoded,
				MIME:      mime,
				Width:     target,
				Height:    max(height*target/width, 1),
				Scaled:    target < width,
				Quality:   quality,
				Reencoded: true,
			}, nil
		}
		if target <= floor && (mime == "image/png" || quality <= rdpImageQualityFloor) {
			break
		}
	}
	return fittedImage{}, &contract.Fault{Code: "response_budget"}
}

// fitGIFImage fits an animated GIF by downscaling every frame and re-quantizing
// onto the same palette. Frame count, delays and loop count are preserved; the
// declared floor is the same width floor as a still image.
func fitGIFImage(data []byte, budget int) (fittedImage, error) {
	anim, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil {
		return fittedImage{}, fmt.Errorf("rdp: decoding an inline GIF: %w", err)
	}
	width, height := anim.Config.Width, anim.Config.Height
	if width <= 0 || height <= 0 || len(anim.Image) == 0 {
		return fittedImage{}, &contract.Fault{Code: "response_budget"}
	}
	floor := min(rdpImageFitFloorWidth, width)
	target := width
	var encoded []byte
	for step := 0; step < rdpImageFitSteps; step++ {
		if step == 0 {
			target = fitTargetWidth(width, len(data), budget)
		} else {
			target = fitTargetWidth(target, len(encoded), budget)
		}
		target = max(min(target, width), floor)
		encoded, err = encodeGIFImage(anim, target)
		if err != nil {
			return fittedImage{}, fmt.Errorf("rdp: re-encoding an inline GIF: %w", err)
		}
		if len(encoded) <= budget {
			return fittedImage{
				Data:      encoded,
				MIME:      "image/gif",
				Width:     target,
				Height:    max(height*target/width, 1),
				Scaled:    target < width,
				Reencoded: true,
			}, nil
		}
		if target <= floor {
			break
		}
	}
	return fittedImage{}, &contract.Fault{Code: "response_budget"}
}

func encodeGIFImage(anim *gif.GIF, width int) ([]byte, error) {
	out := &gif.GIF{LoopCount: anim.LoopCount, BackgroundIndex: anim.BackgroundIndex}
	for index, frame := range anim.Image {
		scaled := resizeToWidth(frame, width)
		paletted := image.NewPaletted(scaled.Bounds(), palette.Plan9)
		draw.FloydSteinberg.Draw(paletted, paletted.Bounds(), scaled, scaled.Bounds().Min)
		out.Image = append(out.Image, paletted)
		delay := 1
		if index < len(anim.Delay) {
			delay = max(anim.Delay[index], 1)
		}
		out.Delay = append(out.Delay, delay)
	}
	if len(out.Image) > 0 {
		out.Config = image.Config{
			ColorModel: color.Palette(palette.Plan9),
			Width:      out.Image[0].Bounds().Dx(),
			Height:     out.Image[0].Bounds().Dy(),
		}
	}
	var buf bytes.Buffer
	if err := gif.EncodeAll(&buf, out); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fitTargetWidth proposes the next width from the current encoded size. The
// square root reflects that encoded size grows with pixel count, and the 0.92
// factor keeps the step conservative. A proposal that does not shrink forces
// progress instead of looping on the same geometry.
func fitTargetWidth(width, currentBytes, budget int) int {
	if width <= 1 {
		return 1
	}
	if currentBytes <= 0 || budget <= 0 {
		return width / 2
	}
	ratio := math.Sqrt(float64(budget)/float64(currentBytes)) * 0.92
	target := int(float64(width) * ratio)
	if target >= width {
		target = width * 3 / 4
	}
	if target >= width {
		target = width - 1
	}
	return max(target, 1)
}
