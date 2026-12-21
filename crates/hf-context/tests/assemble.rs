//! Tests for token-budget context assembly.

use hf_context::{assemble, estimate_tokens, total_tokens};
use hf_core::types::{Message, Role};

fn msg(role: Role, content: &str) -> Message {
    Message::new(role, content)
}

#[test]
fn estimate_is_roughly_chars_over_four() {
    assert_eq!(estimate_tokens(""), 0);
    assert_eq!(estimate_tokens("abcd"), 1);
    assert_eq!(estimate_tokens("abcde"), 2);
}

#[test]
fn keeps_system_and_recent_drops_oldest() {
    // ~4 tokens each (16 chars). Budget allows system + ~2 turns.
    let messages = vec![
        msg(Role::System, "you are the system prompt here!!"), // ~8 tokens
        msg(Role::User, "oldest user message 16char"),
        msg(Role::Assistant, "old assistant reply  16ch"),
        msg(Role::User, "recent user message here!"),
        msg(Role::Assistant, "newest assistant reply!!!"),
    ];
    let sys = estimate_tokens(&messages[0].content);
    // Budget: system + the two newest non-system messages.
    let budget =
        sys + estimate_tokens(&messages[3].content) + estimate_tokens(&messages[4].content);

    let out = assemble(&messages, budget);

    // System always kept.
    assert!(matches!(out[0].role, Role::System));
    // The two newest non-system are present; the two oldest are dropped.
    assert!(out.iter().any(|m| m.content == "recent user message here!"));
    assert!(out.iter().any(|m| m.content == "newest assistant reply!!!"));
    assert!(!out
        .iter()
        .any(|m| m.content == "oldest user message 16char"));
    // Order is preserved (system first, then chronological).
    assert!(total_tokens(&out) <= budget);
}

#[test]
fn over_budget_system_still_returned() {
    let messages = vec![msg(Role::System, "a very long system prompt that exceeds")];
    let out = assemble(&messages, 1);
    assert_eq!(out.len(), 1);
}

#[test]
fn newest_user_message_over_budget_is_truncated_not_dropped() {
    let huge = format!("HEAD{}TAIL", "u".repeat(40_000));
    let messages = vec![
        msg(Role::System, "system prompt"),
        msg(Role::User, "an older question"),
        msg(Role::Assistant, "an older answer"),
        msg(Role::User, &huge),
    ];
    let budget = 500;

    let out = assemble(&messages, budget);

    let last = out.last().expect("the request is not empty");
    assert_eq!(last.role, Role::User, "the newest user message is sent");
    assert!(last.content.starts_with("HEAD"), "keeps the head");
    assert!(last.content.ends_with("TAIL"), "keeps the tail");
    assert!(last.content.contains("truncated"), "marks the cut");
    assert!(total_tokens(&out) <= budget, "stays inside the budget");
}

#[test]
fn newest_user_message_over_budget_keeps_the_tool_turns_after_it() {
    let huge = "u".repeat(40_000);
    let messages = vec![
        msg(Role::System, "system prompt"),
        msg(Role::User, &huge),
        msg(Role::Assistant, "calling a tool"),
        msg(Role::Tool, "tool output"),
    ];

    let out = assemble(&messages, 500);

    let roles: Vec<Role> = out.iter().map(|m| m.role).collect();
    assert_eq!(
        roles,
        vec![Role::System, Role::User, Role::Assistant, Role::Tool]
    );
}

/// A cut that lands inside a multi-byte character moves to the nearest
/// character border instead of splitting it.
#[test]
fn a_truncated_message_of_wide_characters_is_cut_between_characters() {
    let wide = "\u{4e2d}".repeat(20_000);
    // The cut position follows the budget, so neighbouring budgets place it at
    // every offset inside a three-byte character.
    for budget in 500..504 {
        let messages = vec![msg(Role::System, "system prompt"), msg(Role::User, &wide)];

        let out = assemble(&messages, budget);

        let last = out.last().expect("the request is not empty");
        assert_eq!(last.role, Role::User);
        assert!(last.content.starts_with('\u{4e2d}'), "keeps the head");
        assert!(last.content.ends_with('\u{4e2d}'), "keeps the tail");
        assert!(last.content.contains("truncated"), "marks the cut");
        assert!(total_tokens(&out) <= budget, "stays inside the budget");
    }
}

/// An answer too large for the budget closes the window before the question
/// in front of it is reached. The question fits, so it is sent whole.
#[test]
fn a_question_behind_an_oversized_answer_is_sent_whole() {
    let huge = "a".repeat(40_000);
    let messages = vec![
        msg(Role::System, "system prompt"),
        msg(Role::User, "the question"),
        msg(Role::Assistant, &huge),
    ];

    let out = assemble(&messages, 500);

    let sent: Vec<(Role, &str)> = out.iter().map(|m| (m.role, m.content.as_str())).collect();
    assert_eq!(
        sent,
        vec![
            (Role::System, "system prompt"),
            (Role::User, "the question")
        ]
    );
}

/// A history that starts with an answer (its question was compacted away)
/// is sent from the first user turn on: providers reject a request whose
/// first message is not the user's.
#[test]
fn an_answer_with_no_question_before_it_is_not_sent_first() {
    let messages = vec![
        msg(Role::System, "system prompt"),
        msg(Role::Assistant, "an answer whose question is gone"),
        msg(Role::User, "the next question"),
        msg(Role::Assistant, "its answer"),
    ];

    let out = assemble(&messages, 500);

    let roles: Vec<Role> = out.iter().map(|m| m.role).collect();
    assert_eq!(roles, vec![Role::System, Role::User, Role::Assistant]);
}
