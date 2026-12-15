//! Approval quorum, binding, replay and expiry tests.

use jiff::{SignedDuration, Timestamp};
use termquorum_protocol::{AgentInfo, ApprovalStatus, Decision, EnvironmentClass, VoteDecision};
use termquorum_quorumguard::approvals::vote_message;
use termquorum_quorumguard::{
    ApprovalBook, ApprovalError, Evaluation, Policy, RequestDetails, ReviewerKey, ReviewerKind, ReviewerRegistry, StrategyKind, Subject,
    evaluate,
};

fn agent() -> AgentInfo {
    AgentInfo {
        id: "agent-1".into(),
        kind: "custom".into(),
        display_name: "A".into(),
        environments: EnvironmentClass::ALL.to_vec(),
        allowed_executables: vec![],
        denied_executables: vec![],
        max_runtime_secs: 60,
        require_approval: false,
        workspace: None,
        max_tokens: None,
        max_cost_usd: None,
        enabled: true,
    }
}

fn eval_for(cmd: &str, env: EnvironmentClass) -> Evaluation {
    evaluate(&Policy::default_policy(), &agent(), Subject::Shell { command: cmd, cwd: None, environment: env })
}

fn details() -> RequestDetails {
    RequestDetails { target: "local".into(), executable: "rm".into(), args: vec![], cwd: String::new(), source: "hook".into() }
}

struct People {
    reg: ReviewerRegistry,
    alice: ReviewerKey,
    bob: ReviewerKey,
    carol: ReviewerKey,
    bot: ReviewerKey,
}

fn people() -> People {
    let alice = ReviewerKey::generate().unwrap();
    let bob = ReviewerKey::generate().unwrap();
    let carol = ReviewerKey::generate().unwrap();
    let bot = ReviewerKey::generate().unwrap();
    let mut reg = ReviewerRegistry::default();
    reg.add("alice", &alice.public_key_hex(), ReviewerKind::Human, vec!["owner".into()]).unwrap();
    reg.add("bob", &bob.public_key_hex(), ReviewerKind::Human, vec![]).unwrap();
    reg.add("carol", &carol.public_key_hex(), ReviewerKind::Human, vec![]).unwrap();
    reg.add("review-bot", &bot.public_key_hex(), ReviewerKind::Agent, vec!["owner".into()]).unwrap();
    People { reg, alice, bob, carol, bot }
}

fn settings(strategy: StrategyKind) -> termquorum_quorumguard::policy::ApprovalSettings {
    let mut s = Policy::default_policy().approval;
    s.approval_strategy = strategy;
    s.independent_strategy = strategy;
    s
}

#[test]
fn single_approval_then_single_use() {
    let p = people();
    let ev = eval_for("rm -rf ./build", EnvironmentClass::Development);
    assert_eq!(ev.result.decision, Decision::RequireApproval);
    let mut book = ApprovalBook::default();
    let now = Timestamp::now();
    let info = book.create(&ev, details(), &settings(StrategyKind::Single), now);
    assert_eq!(info.status, ApprovalStatus::Pending);
    // Not yet approved.
    assert_eq!(book.consume(&info.id, &info.request_digest, now).unwrap_err(), ApprovalError::NotApproved);
    let vote = p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now);
    let after = book.vote(&vote, &p.reg, now).unwrap();
    assert_eq!(after.status, ApprovalStatus::Approved);
    // Bound to the digest: a different command cannot use it.
    assert_eq!(book.consume(&info.id, &"0".repeat(64), now).unwrap_err(), ApprovalError::DigestMismatch);
    book.consume(&info.id, &info.request_digest, now).unwrap();
    // Replay fails.
    assert_eq!(book.consume(&info.id, &info.request_digest, now).unwrap_err(), ApprovalError::AlreadyConsumed);
}

#[test]
fn two_independent_needs_two_distinct_humans() {
    let p = people();
    let ev = eval_for("rm -rf /etc", EnvironmentClass::Development);
    assert_eq!(ev.result.decision, Decision::RequireIndependentReview);
    let mut book = ApprovalBook::default();
    let now = Timestamp::now();
    let info = book.create(&ev, details(), &Policy::default_policy().approval, now);
    assert_eq!(info.strategy, "two_independent");
    let a = p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now);
    assert_eq!(book.vote(&a, &p.reg, now).unwrap().status, ApprovalStatus::Pending);
    // Same reviewer twice does not count twice.
    let a2 = p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now + SignedDuration::from_secs(1));
    assert_eq!(book.vote(&a2, &p.reg, now).unwrap_err(), ApprovalError::DuplicateVote("alice".into()));
    // An AI reviewer is recorded but not counted.
    let bot = p.bot.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "review-bot", now);
    let after_bot = book.vote(&bot, &p.reg, now).unwrap();
    assert_eq!(after_bot.status, ApprovalStatus::Pending);
    assert!(after_bot.votes.iter().any(|v| v.reviewer == "review-bot" && !v.counted));
    let b = p.bob.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "bob", now);
    assert_eq!(book.vote(&b, &p.reg, now).unwrap().status, ApprovalStatus::Approved);
}

#[test]
fn forged_and_misdirected_votes_are_rejected() {
    let p = people();
    let ev = eval_for("rm -rf ./build", EnvironmentClass::Development);
    let mut book = ApprovalBook::default();
    let now = Timestamp::now();
    let info = book.create(&ev, details(), &settings(StrategyKind::Single), now);
    // Bob signs but claims to be Alice.
    let forged = p.bob.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now);
    assert_eq!(book.vote(&forged, &p.reg, now).unwrap_err(), ApprovalError::BadSignature("alice".into()));
    // A valid vote for a different digest.
    let other = p.alice.sign_vote(&info.id, &"ab".repeat(32), VoteDecision::Approve, "alice", now);
    assert_eq!(book.vote(&other, &p.reg, now).unwrap_err(), ApprovalError::DigestMismatch);
    // Unregistered reviewer.
    let stranger = ReviewerKey::generate().unwrap();
    let s = stranger.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "mallory", now);
    assert_eq!(book.vote(&s, &p.reg, now).unwrap_err(), ApprovalError::UnknownReviewer("mallory".into()));
    // Tampering with the decision after signing breaks the signature.
    let mut flipped = p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Reject, "alice", now);
    flipped.decision = VoteDecision::Approve;
    assert_eq!(book.vote(&flipped, &p.reg, now).unwrap_err(), ApprovalError::BadSignature("alice".into()));
    // A vote copied from one approval to another fails: the id is signed.
    let info2 = book.create(&ev, details(), &settings(StrategyKind::Single), now);
    let mut moved = p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now);
    moved.approval_id = info2.id.clone();
    assert!(book.vote(&moved, &p.reg, now).is_err());
}

#[test]
fn expiry_blocks_votes_and_use() {
    let p = people();
    let ev = eval_for("rm -rf ./build", EnvironmentClass::Development);
    let mut book = ApprovalBook::default();
    let now = Timestamp::now();
    let info = book.create(&ev, details(), &settings(StrategyKind::Single), now);
    let vote = p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now);
    book.vote(&vote, &p.reg, now).unwrap();
    let later = now + SignedDuration::from_secs(Policy::default_policy().approval.ttl_secs as i64 + 1);
    assert_eq!(book.consume(&info.id, &info.request_digest, later).unwrap_err(), ApprovalError::Expired);

    let info2 = book.create(&ev, details(), &settings(StrategyKind::Single), now);
    let late_vote = p.alice.sign_vote(&info2.id, &info2.request_digest, VoteDecision::Approve, "alice", later);
    assert_eq!(book.vote(&late_vote, &p.reg, later).unwrap_err(), ApprovalError::Expired);
    assert_eq!(book.expire(later).len(), 0, "already marked expired");
}

#[test]
fn rejection_is_a_veto() {
    let p = people();
    let ev = eval_for("rm -rf /etc", EnvironmentClass::Development);
    let mut book = ApprovalBook::default();
    let now = Timestamp::now();
    let info = book.create(&ev, details(), &settings(StrategyKind::Majority), now);
    book.vote(&p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now), &p.reg, now).unwrap();
    let r = book.vote(&p.carol.sign_vote(&info.id, &info.request_digest, VoteDecision::Reject, "carol", now), &p.reg, now).unwrap();
    assert_eq!(r.status, ApprovalStatus::Rejected);
    let b = p.bob.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "bob", now);
    assert!(matches!(book.vote(&b, &p.reg, now), Err(ApprovalError::NotPending(ApprovalStatus::Rejected))));
}

#[test]
fn majority_and_role_strategies() {
    let p = people();
    let ev = eval_for("rm -rf /etc", EnvironmentClass::Development);
    let now = Timestamp::now();
    let mut book = ApprovalBook::default();
    let m = book.create(&ev, details(), &settings(StrategyKind::Majority), now);
    book.vote(&p.alice.sign_vote(&m.id, &m.request_digest, VoteDecision::Approve, "alice", now), &p.reg, now).unwrap();
    // 1 of 3 humans is not a majority.
    assert_eq!(book.get(&m.id).unwrap().status, ApprovalStatus::Pending);
    let after = book.vote(&p.bob.sign_vote(&m.id, &m.request_digest, VoteDecision::Approve, "bob", now), &p.reg, now).unwrap();
    assert_eq!(after.status, ApprovalStatus::Approved);

    let r = book.create(&ev, details(), &settings(StrategyKind::Role), now);
    // Bob has no role; the bot has the role but is not human.
    book.vote(&p.bob.sign_vote(&r.id, &r.request_digest, VoteDecision::Approve, "bob", now), &p.reg, now).unwrap();
    book.vote(&p.bot.sign_vote(&r.id, &r.request_digest, VoteDecision::Approve, "review-bot", now), &p.reg, now).unwrap();
    assert_eq!(book.get(&r.id).unwrap().status, ApprovalStatus::Pending);
    let ok = book.vote(&p.alice.sign_vote(&r.id, &r.request_digest, VoteDecision::Approve, "alice", now), &p.reg, now).unwrap();
    assert_eq!(ok.status, ApprovalStatus::Approved);
}

#[test]
fn vote_message_format_is_stable() {
    assert_eq!(
        vote_message("id1", "dd", VoteDecision::Approve, "alice", "2026-12-15T00:00:00.000Z"),
        "termquorum-approval/1|id1|dd|approve|alice|2026-12-15T00:00:00.000Z"
    );
}

#[test]
fn registry_round_trips_and_rejects_duplicates() {
    let p = people();
    let text = p.reg.to_toml();
    let back = ReviewerRegistry::parse(&text).unwrap();
    assert_eq!(back.humans(), 3);
    let mut r = back.clone();
    assert!(r.add("alice2", &p.alice.public_key_hex(), ReviewerKind::Human, vec![]).is_err());
    assert!(r.add("alice", &ReviewerKey::generate().unwrap().public_key_hex(), ReviewerKind::Human, vec![]).is_err());
    assert!(r.add("a|b", &ReviewerKey::generate().unwrap().public_key_hex(), ReviewerKind::Human, vec![]).is_err());
}

#[test]
fn reviewer_key_persists_protected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reviewer.key");
    let a = ReviewerKey::load_or_create(&path).unwrap();
    let b = ReviewerKey::load_or_create(&path).unwrap();
    assert_eq!(a.public_key_hex(), b.public_key_hex());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn approvals_do_not_transfer_between_requests() {
    // Two evaluations of the same command get different digests.
    let a = eval_for("rm -rf ./build", EnvironmentClass::Development);
    let b = eval_for("rm -rf ./build", EnvironmentClass::Development);
    assert_ne!(a.result.request_digest, b.result.request_digest);
    let p = people();
    let mut book = ApprovalBook::default();
    let now = Timestamp::now();
    let info = book.create(&a, details(), &settings(StrategyKind::Single), now);
    book.vote(&p.alice.sign_vote(&info.id, &info.request_digest, VoteDecision::Approve, "alice", now), &p.reg, now).unwrap();
    assert_eq!(book.consume(&info.id, &b.result.request_digest, now).unwrap_err(), ApprovalError::DigestMismatch);
}
