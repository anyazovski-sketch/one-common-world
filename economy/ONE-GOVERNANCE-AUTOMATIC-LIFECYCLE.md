# ONE Governance Automatic Lifecycle

**Status:** Implemented reference scheduler; constitutional lifecycle parameters and certified census production remain deployment/ratification requirements.

## Scope

The scheduler advances proposal states without an operator manually calling
`start_voting` or `close_voting`. The existing Governance Store remains the
source of proposal, ballot and decision state. The existing Governance-to-Reward
Bridge continues to submit closed decisions to BFT and create rewards only after
BFT finality.

## Lifecycle

1. A proposal enters `discussion` when submitted.
2. The scheduler reads an explicit `discussion_duration_seconds` and certified
   electorate evidence from the configured lifecycle policy provider.
3. At `proposal.created_at + discussion_duration_seconds`, the scheduler
   freezes the electorate and starts voting using the certified Census evidence.
4. The vote duration and quorum/approval thresholds are read from the exact
   versioned ruleset hash pinned in that Census certificate.
5. At `voting_started_at + vote_duration_seconds`, the scheduler closes voting
   and computes the result using the existing Governance Store rules.
6. The existing GovernanceRewardBridge detects the closed decision, submits it
   through BFT, and only after finality creates and submits eligible reward
   claims through Treasury.

Scheduled transition timestamps are derived from proposal creation and the
pinned ruleset, rather than each node's polling time. Polling jitter therefore
does not alter the scheduled timestamp. State transitions are naturally
idempotent: a proposal no longer in the expected source state is not advanced
again.

## Runtime wiring

Construct `GovernanceLifecycleScheduler(governance_store, policy_provider, policy_verifier)`
and pass it to `P2PNode(..., governance_lifecycle_scheduler=scheduler)`.
P2P starts and stops the background task with the node lifecycle.

The policy provider receives the signed proposal and must return an object
containing the following fields. The separate policy verifier must validate the
provider's policy against the network's trusted, ratified policy source; a local
unverified duration is rejected:

- `discussion_duration_seconds`: a positive integer from an approved,
  versioned governance policy; no default is invented.
- `policy_verifier(proposal, policy)`: a deployment-provided verifier that
  must return exactly `True` only for an approved, authentic policy proof.
- `census_certificate` and `checkpoint_certificate`: the quorum-certified
  Constitutional Identity Census evidence required by a Census-enabled
  Governance Store.
- Optionally `electorate_snapshot` only where the node is explicitly operating
  in legacy electorate mode. Production deployments should use certified
  Census evidence.

Example shape (values are illustrative configuration, not ratified OCW policy):

```python
def lifecycle_policy_for(proposal):
    return {
        "discussion_duration_seconds": approved_policy.discussion_seconds(proposal),
        "census_certificate": census_service.certificate_for(proposal),
        "checkpoint_certificate": census_service.checkpoint_for(proposal),
    }

scheduler = GovernanceLifecycleScheduler(
    governance_store,
    lifecycle_policy_for,
    verify_lifecycle_policy,
)
```

The scheduler requires a validator node, completed bootstrap verification,
BFT, and the Constitutional Rules Engine. Nodes without the required policy or
proof remain fail-closed and record the proposal-specific error in
`last_errors`.

## Safety boundaries and remaining work

- The project has not yet ratified a discussion duration. The provider must
  supply it from a future approved/versioned policy; missing values block
  automatic transitions.
- Vote duration is already part of the versioned Constitutional Ruleset, but
  it is only trusted after bootstrap verification and is pinned by the
  certified Census.
- Automated Census creation/refresh and a network-wide policy provider are
  deployment integrations; the scheduler verifies the supplied evidence via
  the existing Governance Store rather than inventing a roster.
- This scheduler does not create a new consensus protocol. Closed decisions and
  reward claims still require existing BFT finality.
- The scheduler currently performs proposal transitions in the local
  Governance Store. Production multi-validator rollout must ensure all
  validators receive identical signed ballots and certified Census evidence;
  the BFT decision verifier remains the final cross-validator check.
- Wall-clock execution is used only to decide whether a deterministic scheduled
  timestamp has elapsed. Operators must maintain synchronized clocks. A future
  consensus-height-based clock can remove dependence on wall-clock trust.
- Co-authored initiative reward allocation remains blocked until its policy is
  ratified. The unresolved creator reward trigger is not included.
- This is reference implementation code, not production certification.

## Tests

The lifecycle tests verify deterministic discussion/voting deadlines,
restart-safe state-driven retries, missing-policy fail-closed behavior, and
mandatory BFT/Rules Engine binding. End-to-end BFT/reward execution remains
covered by the Governance-to-Reward integration tests.
