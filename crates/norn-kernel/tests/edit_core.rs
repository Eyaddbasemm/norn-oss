use norn_kernel::edit_core::{
    EditError, MAX_TEXT_BYTES, Side, TextEdit, TextOp, apply, difference, rebase, transform,
};
use norn_testkit::assert_hegel;
use norn_testkit::hegel::{TestCase, generators as gs};

const LETTERS: &str = "ab\u{645}\u{64e}\u{1f600}\u{200d}\n";

fn text(tc: &TestCase, most: usize) -> String {
    tc.draw(gs::text().alphabet(LETTERS).max_size(most))
}

fn between(tc: &TestCase, least: usize, most: usize) -> usize {
    tc.draw(gs::integers::<usize>().min_value(least).max_value(most))
}

fn end(op: &TextOp) -> usize {
    op.pos.saturating_add(op.delete)
}

fn edit(tc: &TestCase, of: &str) -> Result<TextEdit, EditError> {
    let length = of.chars().count();
    let mut from = 0;
    let mut ops = Vec::new();
    for _ in 0..between(tc, 0, 4) {
        let pos = between(tc, from, length);
        let op = TextOp {
            pos,
            delete: between(tc, pos, length).saturating_sub(pos),
            insert: text(tc, 3),
        };
        from = end(&op);
        ops.push(op);
    }
    TextEdit::new(ops)
}

fn insert(pos: usize, insert: String) -> Result<TextEdit, EditError> {
    TextEdit::new(vec![TextOp {
        pos,
        delete: 0,
        insert,
    }])
}

#[test]
fn an_edit_is_a_splice_of_whole_characters_within_the_byte_limit() {
    assert_hegel(256, |tc| {
        let before = text(&tc, 12);
        let ops: Vec<TextOp> = (0..between(&tc, 0, 3))
            .map(|_| TextOp {
                pos: between(&tc, 0, 14),
                delete: between(&tc, 0, 14),
                insert: text(&tc, 4),
            })
            .collect();
        let ordered = ops.windows(2).all(|pair| pair[1].pos >= end(&pair[0]));
        let max_bytes = between(&tc, 0, 40);
        let mut letters: Vec<char> = before.chars().collect();
        let within = ops.iter().all(|op| end(op) <= letters.len());
        let found = TextEdit::new(ops.clone()).and_then(|edit| {
            assert_eq!(edit.fits(&before), within);
            apply(&before, &edit, max_bytes)
        });
        let expected = if !ordered {
            Err(EditError::Unordered)
        } else if !within {
            Err(EditError::OutOfBounds)
        } else {
            for op in ops.iter().rev() {
                letters.splice(op.pos..end(op), op.insert.chars());
            }
            let edited: String = letters.into_iter().collect();
            if edited.len() > max_bytes {
                Err(EditError::TooLong { max_bytes })
            } else {
                Ok(edited)
            }
        };
        assert_eq!(found, expected);
    });
}

#[test]
fn no_field_limit_exceeds_the_prose_limit() -> Result<(), EditError> {
    let most = "\u{645}".repeat(MAX_TEXT_BYTES.midpoint(0));
    let full = apply("", &insert(0, most.clone())?, usize::MAX);
    assert_eq!(full.as_ref(), Ok(&most));
    let max_bytes = MAX_TEXT_BYTES;
    let longer = apply(&most, &insert(1, "a".to_owned())?, usize::MAX);
    assert_eq!(longer, Err(EditError::TooLong { max_bytes }));
    Ok(())
}

#[test]
fn concurrent_edits_converge_in_either_order() {
    assert_hegel(512, |tc| {
        let base = text(&tc, 12);
        let earlier = edit(&tc, &base).unwrap();
        let later = edit(&tc, &base).unwrap();
        let both = |first: &TextEdit, second: &TextEdit, side: Side| {
            let once = apply(&base, first, MAX_TEXT_BYTES)?;
            apply(&once, &transform(second, first, side), MAX_TEXT_BYTES)
        };
        let found = both(&earlier, &later, Side::Later);
        assert!(found.is_ok(), "{base:?} {earlier:?} {later:?}");
        assert_eq!(
            found,
            both(&later, &earlier, Side::Earlier),
            "{base:?} {earlier:?} {later:?}"
        );
    });
}

#[test]
fn text_put_in_the_same_place_keeps_the_order_of_commits() {
    assert_hegel(256, |tc| {
        let base = text(&tc, 8);
        let pos = between(&tc, 0, base.chars().count());
        let mut later = Vec::new();
        let mut added = String::new();
        for letter in ["1", "2", "3", "4"] {
            let own = letter.repeat(between(&tc, 1, 3));
            added.push_str(&own);
            let edit = insert(pos, own).unwrap();
            later.push(rebase(edit, &base, &later, MAX_TEXT_BYTES).unwrap());
        }
        let expected = apply(&base, &insert(pos, added).unwrap(), MAX_TEXT_BYTES);
        assert_eq!(later.pop(), expected.ok());
    });
}

#[test]
fn a_difference_leads_from_one_text_to_the_other() {
    assert_hegel(256, |tc| {
        let (before, after) = (text(&tc, 12), text(&tc, 12));
        let edit = difference(&before, &after);
        assert_eq!(edit.ops().is_empty(), before == after);
        assert_eq!(apply(&before, &edit, MAX_TEXT_BYTES), Ok(after));
    });
}

#[test]
fn an_edit_past_the_end_of_its_base_is_refused() -> Result<(), EditError> {
    let later = ["a much longer text".to_owned()];
    let edit = insert(3, "x".to_owned())?;
    assert_eq!(
        rebase(edit, "ab", &later, MAX_TEXT_BYTES),
        Err(EditError::OutOfBounds)
    );
    Ok(())
}
