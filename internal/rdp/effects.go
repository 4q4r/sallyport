package rdp

import "github.com/4q4r/sallyport/internal/contract"

// effectCheck is one caller's contract.CheckEffect bound to its Call. Every
// public state transition in this package takes the check under the lock that
// owns the transition and invokes it immediately before the mutation, so a
// gate that cannot authorize the effect leaves the state untouched.
type effectCheck func(kind contract.ReceiptKind, candidate any) error

// gateFor binds a caller's BeforeEffect to the closed receipt boundary. A nil
// BeforeEffect is not "no gate": contract.CheckEffect answers response_budget,
// so a facade call can never mutate state unguarded.
func gateFor(call contract.Call) effectCheck {
	return func(kind contract.ReceiptKind, candidate any) error {
		return contract.CheckEffect(call, kind, candidate)
	}
}

// checkGate applies a gate and fails closed when it is nil. Only agent-internal
// bookkeeping (a task registry on the served side, whose operation was already
// gated on the controller) may pass nil; every controller-facing call builds
// its gate with gateFor and therefore cannot reach this branch.
func checkGate(gate effectCheck, kind contract.ReceiptKind, candidate any) error {
	if gate == nil {
		return contract.CheckEffect(contract.Call{}, kind, candidate)
	}
	return gate(kind, candidate)
}
