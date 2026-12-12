# ONE Governance Automatic Lifecycle

**Status:** Implemented reference scheduler; constitutional lifecycle parameters and certified census production remain deployment/ratification requirements.

## Scope

The scheduler no longer mutates Governance state locally. It constructs a
canonical lifecycle command and submits it to the active BFT leader. The
command is validated by every validator before PREPARE and applied to the local
Governance Store only from the BFT-finalized commit handler. The existing
Governance Store remains the source of proposal, ballot and decision state. The existing Governance-to-Reward
Bridge continues to submit closed decisions to BFT and create rewards only after
BFT finality.

## Lifecycle

1. A proposal enters `discussion` when submitted.
2. The scheduler reads an explicit `discussion_duration_seconds` and certified
   electorate evidence from the configured lifecycle policy provider.
3. At `proposal.created_at + discussion_duration_seconds`, the scheduler
   submits a `discussion_to_voting` lifecycle command. Validators verify the
   signed proposal, approved policy proof, deterministic deadline and certified
   Census evidence. The electorate is frozen only after the command reaches BFT
   finality.
4. The vote duration and quorum/approval thresholds are read from the exact
   versioned ruleset hash pinned in that Census certificate.
5. At `voting_started_at + vote_duration_seconds`, the scheduler submits a
   `voting_to_closed` command. The command commits the exact ballot-set hash;
   validators reject it if their signed ballot sets differ. Voting is closed
   and the deterministic result is computed only after BFT finality.
6. The existing GovernanceRewardBridge detects the closed decision, submits it
   through BFT, and only after finality creates and submits eligible reward
   claims through Treasury.

Scheduled transition timestamps are derived from proposal creation and the
pinned ruleset, rather than each node's polling time. Polling jitter therefore
does not alter the scheduled timestamp. The transition command is canonical
and bound to the proposal hash; closing is additionally bound to the exact
ballot-set hash. Validators reject mismatched local state. Replayed finalized
commands are idempotent and do not repeat state changes.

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
BFT, the BFT commit-certificate archive, and the Constitutional Rules Engine. Nodes without the required policy or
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
- Lifecycle state changes are applied locally only after BFT finality. A
  transition proposal is rejected if the validator's proposal hash or ballot
  set differs from the committed command. Production rollout must ensure all
  validators receive identical signed ballots and certified Census evidence.
- Wall-clock execution is used only to decide when to submit a deterministic
  transition proposal. Wall-clock time is not itself a consensus decision;
  validators agree on the exact timestamp in the BFT command. Each validator
  also checks its local wall clock before accepting a new transition proposal;
  this is a conservative not-before guard, not a cryptographic network clock.
  Operators must still maintain synchronized clocks to avoid late/early
  proposal attempts. Historical BFT replay skips the wall-clock check because
  the archived commit certificate is authoritative. A future consensus-height-
  based or quorum-attested clock can remove this operational dependency.
- Co-authored initiative reward allocation remains blocked until its policy is
  ratified. The unresolved creator reward trigger is not included.
- This is reference implementation code, not production certification.

## Tests

The lifecycle tests verify deterministic discussion/voting deadlines,
BFT-command submission, commit-gated state application, restart-idempotent
replay, missing-policy fail-closed behavior, and mandatory BFT/Rules Engine
binding. End-to-end
BFT/reward execution remains covered by the Governance-to-Reward integration
tests.
