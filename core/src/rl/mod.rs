//! RL decision layer: turns the policy's output into client actions.
//!
//! - [`policy`] — ONNX inference over `ppo_vpn_agent.onnx` via `ort`
//!   (Member 1, Week 7), verified against `contracts/policy_test_vectors.json`.
//! - [`gate`] — the decision gate (Member 3, Week 7), ported from
//!   `client/rl_agent/decision_gate.py` and verified against
//!   `contracts/decision_gate_vectors.json`.
//! - [`agent`] — the two joined: policy → softmax → gate → one [`Action`]
//!   per tick (Member 1, Week 7). Carrying the action out is `core::session`.

//!
//! `policy` and `agent` need ONNX Runtime and sit behind the `onnx` feature
//! (on by default); `gate` is pure Rust and always available.

#[cfg(feature = "onnx")]
pub mod agent;
pub mod gate;
#[cfg(feature = "onnx")]
pub mod policy;

#[cfg(feature = "onnx")]
pub use agent::{Action, Agent, AgentStep};
pub use gate::{softmax, Decision, DecisionGate, PolicyAction, ACTION_COUNT, REKEY_ACTION_INDEX};
#[cfg(feature = "onnx")]
pub use policy::{Policy, PolicyError};
