#![deny(clippy::default_numeric_fallback)]
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum FieldPresence<V> {
    Present(V),
    Absent,
    Withheld,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum QueryValue<V> {
    Null,
    NonNull(V),
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RowField<K, V> {
    pub key: K,
    pub value: Option<QueryValue<V>>,
    pub runtime_markings: Option<Vec<usize>>,
    pub static_markings: Option<Vec<usize>>,
}

#[cfg_attr(not(verus_keep_ghost), derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ProjectedField<K, V> {
    pub key: K,
    pub value: QueryValue<V>,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub closed spec fn marking_id_cleared(id: usize, clearance: Seq<bool>) -> bool {
        (id as int) < clearance.len() && clearance[id as int]
    }

    pub closed spec fn markings_list_cleared(
        markings: Seq<usize>,
        clearance: Seq<bool>,
    ) -> bool {
        forall|i: int| 0 <= i < markings.len()
            ==> marking_id_cleared(#[trigger] markings[i], clearance)
    }

    pub closed spec fn opt_seq_view(opt: Option<Vec<usize>>) -> Option<Seq<usize>> {
        match opt {
            Some(v) => Some(v@),
            None => None,
        }
    }

    pub closed spec fn opt_vec_ref_view(opt: Option<&Vec<usize>>) -> Option<Seq<usize>> {
        match opt {
            Some(v) => Some(v@),
            None => None,
        }
    }

    pub closed spec fn markings_cleared(
        runtime_markings: Option<Seq<usize>>,
        static_markings: Option<Seq<usize>>,
        clearance: Seq<bool>,
    ) -> bool {
        match (runtime_markings, static_markings) {
            (Some(r), Some(s)) => {
                markings_list_cleared(r, clearance) && markings_list_cleared(s, clearance)
            }
            (Some(_), None) | (None, Some(_)) | (None, None) => false,
        }
    }

    pub closed spec fn deref_presence<T>(presence: FieldPresence<&T>) -> FieldPresence<T> {
        match presence {
            FieldPresence::Present(v) => FieldPresence::Present(*v),
            FieldPresence::Absent => FieldPresence::Absent,
            FieldPresence::Withheld => FieldPresence::Withheld,
        }
    }

    pub closed spec fn classify_field_spec<V>(
        value: Option<V>,
        runtime_markings: Option<Seq<usize>>,
        static_markings: Option<Seq<usize>>,
        clearance: Seq<bool>,
    ) -> FieldPresence<V> {
        match value {
            None => FieldPresence::Absent,
            Some(v) => if markings_cleared(runtime_markings, static_markings, clearance) {
                FieldPresence::Present(v)
            } else {
                FieldPresence::Withheld
            },
        }
    }

    pub closed spec fn match_equality_spec<V>(
        presence: FieldPresence<QueryValue<V>>,
        expected: QueryValue<V>,
    ) -> bool {
        match presence {
            FieldPresence::Present(actual) => actual == expected,
            FieldPresence::Absent | FieldPresence::Withheld => false,
        }
    }

    pub closed spec fn field_is_visible<K, V>(
        field: RowField<K, V>,
        clearance: Seq<bool>,
    ) -> bool {
        markings_cleared(
            opt_seq_view(field.runtime_markings),
            opt_seq_view(field.static_markings),
            clearance,
        ) && field.value.is_some()
    }

    pub closed spec fn row_field_presence<K, V>(
        fields: Seq<RowField<K, V>>,
        key: K,
        clearance: Seq<bool>,
    ) -> FieldPresence<QueryValue<V>>
        decreases fields.len(),
    {
        if fields.len() == 0 {
            FieldPresence::Absent
        } else if fields[0].key == key {
            classify_field_spec(
                fields[0].value,
                opt_seq_view(fields[0].runtime_markings),
                opt_seq_view(fields[0].static_markings),
                clearance,
            )
        } else {
            row_field_presence(fields.drop_first(), key, clearance)
        }
    }

    pub closed spec fn project_row_spec<K, V>(
        fields: Seq<RowField<K, V>>,
        clearance: Seq<bool>,
    ) -> Seq<ProjectedField<K, V>>
        decreases fields.len(),
    {
        if fields.len() == 0 {
            Seq::empty()
        } else {
            let tail = project_row_spec(fields.drop_first(), clearance);
            match classify_field_spec(
                fields[0].value,
                opt_seq_view(fields[0].runtime_markings),
                opt_seq_view(fields[0].static_markings),
                clearance,
            ) {
                FieldPresence::Present(value) => {
                    seq![ProjectedField { key: fields[0].key, value }] + tail
                }
                FieldPresence::Absent | FieldPresence::Withheld => tail,
            }
        }
    }

    pub closed spec fn projected_lookup_spec<K, V>(
        projected: Seq<ProjectedField<K, V>>,
        key: K,
    ) -> Option<QueryValue<V>>
        decreases projected.len(),
    {
        if projected.len() == 0 {
            None
        } else if projected[0].key == key {
            Some(projected[0].value)
        } else {
            projected_lookup_spec(projected.drop_first(), key)
        }
    }

    pub closed spec fn distinct_keys<K, V>(fields: Seq<RowField<K, V>>) -> bool {
        forall|i: int, j: int|
            0 <= i < fields.len() && 0 <= j < fields.len() && i != j
                ==> (#[trigger] fields[i]).key != (#[trigger] fields[j]).key
    }

    pub closed spec fn filter_matches_row_spec<K, V>(
        fields: Seq<RowField<K, V>>,
        filter: Seq<(K, QueryValue<V>)>,
        clearance: Seq<bool>,
    ) -> bool {
        forall|i: int| 0 <= i < filter.len() ==>
            match_equality_spec(
                row_field_presence(fields, (#[trigger] filter[i]).0, clearance),
                filter[i].1,
            )
    }

    pub closed spec fn opt_markings_equiv(
        left: Option<Seq<usize>>,
        c_left: Seq<bool>,
        right: Option<Seq<usize>>,
        c_right: Seq<bool>,
    ) -> bool {
        match (left, right) {
            (Some(l), Some(r)) => {
                l.len() == r.len()
                    && forall|i: int| 0 <= i < l.len() ==>
                        marking_id_cleared(#[trigger] l[i], c_left)
                            == marking_id_cleared(r[i], c_right)
            }
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }

    pub closed spec fn field_alpha_equiv<K, V>(
        left: RowField<K, V>,
        c_left: Seq<bool>,
        right: RowField<K, V>,
        c_right: Seq<bool>,
    ) -> bool {
        left.key == right.key
            && ((left.value == right.value
                && opt_markings_equiv(
                    opt_seq_view(left.runtime_markings),
                    c_left,
                    opt_seq_view(right.runtime_markings),
                    c_right,
                )
                && opt_markings_equiv(
                    opt_seq_view(left.static_markings),
                    c_left,
                    opt_seq_view(right.static_markings),
                    c_right,
                ))
                || (!field_is_visible(left, c_left) && !field_is_visible(right, c_right)))
    }

    pub proof fn missing_markings_fail_closed(
        runtime_markings: Option<Seq<usize>>,
        static_markings: Option<Seq<usize>>,
        clearance: Seq<bool>,
    )
        requires
            runtime_markings.is_none() || static_markings.is_none(),
        ensures
            !markings_cleared(runtime_markings, static_markings, clearance),
    {}

    pub proof fn out_of_bounds_or_false_marking_blocks_list(
        markings: Seq<usize>,
        clearance: Seq<bool>,
        index: int,
    )
        requires
            0 <= index < markings.len(),
            !marking_id_cleared(markings[index], clearance),
        ensures
            !markings_list_cleared(markings, clearance),
    {}

    pub proof fn markings_list_remap_preserves_clearance(
        left: Seq<usize>,
        c_left: Seq<bool>,
        right: Seq<usize>,
        c_right: Seq<bool>,
    )
        requires
            left.len() == right.len(),
            forall|i: int| 0 <= i < left.len() ==>
                marking_id_cleared(#[trigger] left[i], c_left)
                    == marking_id_cleared(right[i], c_right),
        ensures
            markings_list_cleared(left, c_left) == markings_list_cleared(right, c_right),
    {
        if markings_list_cleared(left, c_left) {
            assert forall|i: int| 0 <= i < right.len()
                implies marking_id_cleared(#[trigger] right[i], c_right) by {
                assert(marking_id_cleared(left[i], c_left));
            }
        }
        if markings_list_cleared(right, c_right) {
            assert forall|i: int| 0 <= i < left.len()
                implies marking_id_cleared(#[trigger] left[i], c_left) by {
                assert(marking_id_cleared(right[i], c_right));
            }
        }
    }

    pub proof fn clearance_table_extension_preserves_list(
        markings: Seq<usize>,
        base: Seq<bool>,
        extra: Seq<bool>,
    )
        requires
            forall|i: int| 0 <= i < markings.len()
                ==> ((#[trigger] markings[i]) as int) < base.len(),
        ensures
            markings_list_cleared(markings, base + extra)
                == markings_list_cleared(markings, base),
    {
        let extended = base + extra;
        assert forall|i: int| 0 <= i < markings.len() implies
            marking_id_cleared(#[trigger] markings[i], extended)
                == marking_id_cleared(markings[i], base) by {
            let id = markings[i] as int;
            assert(id < base.len());
            assert(extended[id] == base[id]);
        }
        markings_list_remap_preserves_clearance(markings, base, markings, extended);
    }

    pub proof fn markings_cleared_monotonic_in_clearance(
        runtime_markings: Option<Seq<usize>>,
        static_markings: Option<Seq<usize>>,
        c_lo: Seq<bool>,
        c_hi: Seq<bool>,
    )
        requires
            c_lo.len() <= c_hi.len(),
            forall|i: int| 0 <= i < c_lo.len() && c_lo[i] ==> #[trigger] c_hi[i],
        ensures
            markings_cleared(runtime_markings, static_markings, c_lo)
                ==> markings_cleared(runtime_markings, static_markings, c_hi),
    {
        if let (Some(r), Some(s)) = (runtime_markings, static_markings) {
            if markings_cleared(Some(r), Some(s), c_lo) {
                assert forall|i: int| 0 <= i < r.len()
                    implies marking_id_cleared(#[trigger] r[i], c_hi) by {
                    assert(marking_id_cleared(r[i], c_lo));
                }
                assert forall|i: int| 0 <= i < s.len()
                    implies marking_id_cleared(#[trigger] s[i], c_hi) by {
                    assert(marking_id_cleared(s[i], c_lo));
                }
            }
        }
    }

    pub proof fn absent_and_withheld_never_match_null<V>(expected: QueryValue<V>)
        ensures
            !match_equality_spec(FieldPresence::<QueryValue<V>>::Absent, QueryValue::Null),
            !match_equality_spec(FieldPresence::<QueryValue<V>>::Withheld, QueryValue::Null),
            !match_equality_spec(FieldPresence::<QueryValue<V>>::Absent, expected),
            !match_equality_spec(FieldPresence::<QueryValue<V>>::Withheld, expected),
            match_equality_spec(
                FieldPresence::Present(QueryValue::<V>::Null),
                QueryValue::<V>::Null,
            ),
    {}

    pub proof fn uncleared_field_is_indistinguishable_from_absent<V>(
        left_value: Option<QueryValue<V>>,
        left_runtime: Option<Seq<usize>>,
        left_static: Option<Seq<usize>>,
        right_value: Option<QueryValue<V>>,
        right_runtime: Option<Seq<usize>>,
        right_static: Option<Seq<usize>>,
        clearance: Seq<bool>,
        expected: QueryValue<V>,
    )
        requires
            !(markings_cleared(left_runtime, left_static, clearance)
                && left_value.is_some()),
            !(markings_cleared(right_runtime, right_static, clearance)
                && right_value.is_some()),
        ensures
            match_equality_spec(
                classify_field_spec(left_value, left_runtime, left_static, clearance),
                expected,
            ) == match_equality_spec(
                classify_field_spec(right_value, right_runtime, right_static, clearance),
                expected,
            ),
            !match_equality_spec(
                classify_field_spec(left_value, left_runtime, left_static, clearance),
                expected,
            ),
            !match_equality_spec(
                classify_field_spec(right_value, right_runtime, right_static, clearance),
                expected,
            ),
    {}

    proof fn row_field_presence_from_index<K, V>(
        fields: Seq<RowField<K, V>>,
        key: K,
        clearance: Seq<bool>,
        index: int,
    )
        requires
            0 <= index <= fields.len(),
            forall|i: int| 0 <= i < index ==> (#[trigger] fields[i]).key != key,
        ensures
            row_field_presence(fields, key, clearance)
                == row_field_presence(fields.skip(index), key, clearance),
        decreases index,
    {
        if index == 0 {
            assert(fields.skip(0) =~= fields);
        } else {
            let tail = fields.drop_first();
            assert(fields[0].key != key);
            assert forall|i: int| 0 <= i < index - 1
                implies (#[trigger] tail[i]).key != key by {
                assert(tail[i] == fields[i + 1]);
            }
            row_field_presence_from_index(tail, key, clearance, index - 1);
            assert(tail.skip(index - 1) =~= fields.skip(index));
        }
    }

    proof fn project_row_head<K, V>(fields: Seq<RowField<K, V>>, clearance: Seq<bool>)
        requires
            fields.len() > 0,
        ensures
            !field_is_visible(fields[0], clearance)
                ==> project_row_spec(fields, clearance)
                    == project_row_spec(fields.drop_first(), clearance),
            field_is_visible(fields[0], clearance) ==> {
                let head = ProjectedField {
                    key: fields[0].key,
                    value: fields[0].value.unwrap(),
                };
                project_row_spec(fields, clearance)
                    == seq![head] + project_row_spec(fields.drop_first(), clearance)
                    && project_row_spec(fields, clearance).len() > 0
                    && project_row_spec(fields, clearance)[0] == head
                    && project_row_spec(fields, clearance).drop_first()
                        == project_row_spec(fields.drop_first(), clearance)
            },
    {
        let tail = project_row_spec(fields.drop_first(), clearance);
        if field_is_visible(fields[0], clearance) {
            let head = ProjectedField {
                key: fields[0].key,
                value: fields[0].value.unwrap(),
            };
            assert(classify_field_spec(
                fields[0].value,
                opt_seq_view(fields[0].runtime_markings),
                opt_seq_view(fields[0].static_markings),
                clearance,
            ) == FieldPresence::Present(fields[0].value.unwrap()));
            assert(project_row_spec(fields, clearance) == seq![head] + tail);
            assert(project_row_spec(fields, clearance).drop_first() =~= tail);
        }
    }

    proof fn key_absent_in_projected<K, V>(
        fields: Seq<RowField<K, V>>,
        key: K,
        clearance: Seq<bool>,
    )
        requires
            forall|i: int| 0 <= i < fields.len() ==> (#[trigger] fields[i]).key != key,
        ensures
            projected_lookup_spec(project_row_spec(fields, clearance), key).is_none(),
        decreases fields.len(),
    {
        if fields.len() > 0 {
            let tail = fields.drop_first();
            assert forall|i: int| 0 <= i < tail.len()
                implies (#[trigger] tail[i]).key != key by {
                assert(tail[i] == fields[i + 1]);
            }
            key_absent_in_projected(tail, key, clearance);
            project_row_head(fields, clearance);
            if field_is_visible(fields[0], clearance) {
                let proj = project_row_spec(fields, clearance);
                assert(fields[0].key != key);
                assert(proj[0].key != key);
                assert(proj.drop_first() == project_row_spec(tail, clearance));
            }
        }
    }

    pub proof fn match_equality_factors_through_projection<K, V>(
        fields: Seq<RowField<K, V>>,
        key: K,
        expected: QueryValue<V>,
        clearance: Seq<bool>,
    )
        requires
            distinct_keys(fields),
        ensures
            match_equality_spec(row_field_presence(fields, key, clearance), expected)
                == (projected_lookup_spec(
                    project_row_spec(fields, clearance),
                    key,
                ) == Some(expected)),
        decreases fields.len(),
    {
        if fields.len() > 0 {
            let tail = fields.drop_first();
            assert forall|i: int, j: int|
                0 <= i < tail.len() && 0 <= j < tail.len() && i != j
                implies (#[trigger] tail[i]).key != (#[trigger] tail[j]).key by {
                assert(tail[i] == fields[i + 1]);
                assert(tail[j] == fields[j + 1]);
            }
            project_row_head(fields, clearance);
            if fields[0].key == key {
                assert forall|i: int| 0 <= i < tail.len()
                    implies (#[trigger] tail[i]).key != key by {
                    assert(tail[i] == fields[i + 1]);
                    assert(fields[0].key != fields[i + 1].key);
                }
                key_absent_in_projected(tail, key, clearance);
                if field_is_visible(fields[0], clearance) {
                    let proj = project_row_spec(fields, clearance);
                    assert(proj[0].key == key);
                    assert(proj[0].value == fields[0].value.unwrap());
                    assert(projected_lookup_spec(proj, key) == Some(fields[0].value.unwrap()));
                } else {
                    assert(project_row_spec(fields, clearance)
                        == project_row_spec(tail, clearance));
                    assert(projected_lookup_spec(
                        project_row_spec(fields, clearance),
                        key,
                    ).is_none());
                }
            } else {
                match_equality_factors_through_projection(tail, key, expected, clearance);
                if field_is_visible(fields[0], clearance) {
                    let proj = project_row_spec(fields, clearance);
                    assert(proj[0].key != key);
                    assert(proj.drop_first() == project_row_spec(tail, clearance));
                    assert(projected_lookup_spec(proj, key)
                        == projected_lookup_spec(project_row_spec(tail, clearance), key));
                }
            }
        }
    }

    pub proof fn uncleared_field_insertion_preserves_projection<K, V>(
        before: Seq<RowField<K, V>>,
        hidden: RowField<K, V>,
        after: Seq<RowField<K, V>>,
        clearance: Seq<bool>,
    )
        requires
            !field_is_visible(hidden, clearance),
        ensures
            project_row_spec(before + seq![hidden] + after, clearance)
                == project_row_spec(before + after, clearance),
        decreases before.len(),
    {
        let with_hidden = before + seq![hidden] + after;
        let without_hidden = before + after;
        if before.len() == 0 {
            assert(with_hidden =~= seq![hidden] + after);
            assert(with_hidden[0] == hidden);
            assert(with_hidden.drop_first() =~= after);
            assert(without_hidden =~= after);
            project_row_head(with_hidden, clearance);
        } else {
            let bt = before.drop_first();
            assert(with_hidden.len() > 0);
            assert(without_hidden.len() > 0);
            assert(with_hidden[0] == before[0]);
            assert(without_hidden[0] == before[0]);
            assert(with_hidden.drop_first() =~= bt + seq![hidden] + after);
            assert(without_hidden.drop_first() =~= bt + after);
            project_row_head(with_hidden, clearance);
            project_row_head(without_hidden, clearance);
            uncleared_field_insertion_preserves_projection(bt, hidden, after, clearance);
        }
    }

    proof fn field_alpha_equiv_same_visibility<K, V>(
        left: RowField<K, V>,
        c_left: Seq<bool>,
        right: RowField<K, V>,
        c_right: Seq<bool>,
    )
        requires
            field_alpha_equiv(left, c_left, right, c_right),
        ensures
            field_is_visible(left, c_left) == field_is_visible(right, c_right),
            field_is_visible(left, c_left) ==> (left.key == right.key && left.value == right.value),
    {
        if field_is_visible(left, c_left) || field_is_visible(right, c_right) {
            if let (Some(lr), Some(rr)) = (
                opt_seq_view(left.runtime_markings),
                opt_seq_view(right.runtime_markings),
            ) {
                markings_list_remap_preserves_clearance(lr, c_left, rr, c_right);
            }
            if let (Some(ls), Some(rs)) = (
                opt_seq_view(left.static_markings),
                opt_seq_view(right.static_markings),
            ) {
                markings_list_remap_preserves_clearance(ls, c_left, rs, c_right);
            }
        }
    }

    pub proof fn alpha_equiv_rows_same_projection<K, V>(
        left: Seq<RowField<K, V>>,
        c_left: Seq<bool>,
        right: Seq<RowField<K, V>>,
        c_right: Seq<bool>,
    )
        requires
            left.len() == right.len(),
            forall|i: int| 0 <= i < left.len()
                ==> #[trigger] field_alpha_equiv(left[i], c_left, right[i], c_right),
        ensures
            project_row_spec(left, c_left) == project_row_spec(right, c_right),
        decreases left.len(),
    {
        if left.len() > 0 {
            let lt = left.drop_first();
            let rt = right.drop_first();
            field_alpha_equiv_same_visibility(left[0], c_left, right[0], c_right);
            assert forall|i: int| 0 <= i < lt.len()
                implies #[trigger] field_alpha_equiv(lt[i], c_left, rt[i], c_right) by {
                assert(lt[i] == left[i + 1]);
                assert(rt[i] == right[i + 1]);
                assert(field_alpha_equiv(left[i + 1], c_left, right[i + 1], c_right));
            }
            alpha_equiv_rows_same_projection(lt, c_left, rt, c_right);
            project_row_head(left, c_left);
            project_row_head(right, c_right);
        }
    }

    pub proof fn projection_equivalence_implies_filter_non_interference<K, V>(
        left: Seq<RowField<K, V>>,
        c_left: Seq<bool>,
        right: Seq<RowField<K, V>>,
        c_right: Seq<bool>,
        filter: Seq<(K, QueryValue<V>)>,
    )
        requires
            distinct_keys(left),
            distinct_keys(right),
            project_row_spec(left, c_left) == project_row_spec(right, c_right),
        ensures
            filter_matches_row_spec(left, filter, c_left)
                == filter_matches_row_spec(right, filter, c_right),
    {
        assert forall|i: int| 0 <= i < filter.len() implies
            match_equality_spec(
                row_field_presence(left, (#[trigger] filter[i]).0, c_left),
                filter[i].1,
            ) == match_equality_spec(
                row_field_presence(right, filter[i].0, c_right),
                filter[i].1,
            ) by {
            match_equality_factors_through_projection(left, filter[i].0, filter[i].1, c_left);
            match_equality_factors_through_projection(right, filter[i].0, filter[i].1, c_right);
        }
    }

    pub proof fn reindexed_secret_fields_do_not_interfere<K, V>(
        left: Seq<RowField<K, V>>,
        c_left: Seq<bool>,
        right: Seq<RowField<K, V>>,
        c_right: Seq<bool>,
        filter: Seq<(K, QueryValue<V>)>,
    )
        requires
            distinct_keys(left),
            distinct_keys(right),
            left.len() == right.len(),
            forall|i: int| 0 <= i < left.len()
                ==> #[trigger] field_alpha_equiv(left[i], c_left, right[i], c_right),
        ensures
            project_row_spec(left, c_left) == project_row_spec(right, c_right),
            filter_matches_row_spec(left, filter, c_left)
                == filter_matches_row_spec(right, filter, c_right),
    {
        alpha_equiv_rows_same_projection(left, c_left, right, c_right);
        projection_equivalence_implies_filter_non_interference(
            left,
            c_left,
            right,
            c_right,
            filter,
        );
    }

    pub proof fn reindexed_withheld_insertion_non_interference<K, V>(
        before_left: Seq<RowField<K, V>>,
        after_left: Seq<RowField<K, V>>,
        c_left: Seq<bool>,
        before_right: Seq<RowField<K, V>>,
        hidden: RowField<K, V>,
        after_right: Seq<RowField<K, V>>,
        c_right: Seq<bool>,
        filter: Seq<(K, QueryValue<V>)>,
    )
        requires
            !field_is_visible(hidden, c_right),
            before_left.len() == before_right.len(),
            after_left.len() == after_right.len(),
            forall|i: int| 0 <= i < before_left.len()
                ==> #[trigger] field_alpha_equiv(
                    before_left[i],
                    c_left,
                    before_right[i],
                    c_right,
                ),
            forall|i: int| 0 <= i < after_left.len()
                ==> #[trigger] field_alpha_equiv(
                    after_left[i],
                    c_left,
                    after_right[i],
                    c_right,
                ),
            distinct_keys(before_left + after_left),
            distinct_keys(before_right + seq![hidden] + after_right),
        ensures
            project_row_spec(before_right + seq![hidden] + after_right, c_right)
                == project_row_spec(before_left + after_left, c_left),
            filter_matches_row_spec(before_right + seq![hidden] + after_right, filter, c_right)
                == filter_matches_row_spec(before_left + after_left, filter, c_left),
    {
        let left = before_left + after_left;
        let right_stripped = before_right + after_right;
        let right = before_right + seq![hidden] + after_right;
        assert forall|i: int| 0 <= i < left.len()
            implies #[trigger] field_alpha_equiv(left[i], c_left, right_stripped[i], c_right) by {
            if i < before_left.len() {
                assert(left[i] == before_left[i]);
                assert(right_stripped[i] == before_right[i]);
            } else {
                let j = i - before_left.len();
                assert(left[i] == after_left[j]);
                assert(right_stripped[i] == after_right[j]);
            }
        }
        uncleared_field_insertion_preserves_projection(before_right, hidden, after_right, c_right);
        alpha_equiv_rows_same_projection(left, c_left, right_stripped, c_right);
        projection_equivalence_implies_filter_non_interference(
            right,
            c_right,
            left,
            c_left,
            filter,
        );
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    result == markings_list_cleared(markings@, clearance@),
))]
pub fn marking_slice_cleared(markings: &[usize], clearance: &[bool]) -> bool {
    let mut index: usize = 0_usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= markings@.len(),
            forall|i: int| 0 <= i < index as int
                ==> marking_id_cleared(#[trigger] markings@[i], clearance@),
        decreases markings.len() - index,
    ))]
    while index < markings.len() {
        let Some(id_ref) = markings.get(index) else {
            return false;
        };
        let id = *id_ref;
        let Some(allowed_ref) = clearance.get(id) else {
            #[cfg(verus_keep_ghost)]
            proof! {
                let witness = index as int;
                assert(0 <= witness < markings@.len());
                assert(!marking_id_cleared(markings@[witness], clearance@));
                assert(!markings_list_cleared(markings@, clearance@));
            }
            return false;
        };
        if !*allowed_ref {
            #[cfg(verus_keep_ghost)]
            proof! {
                let witness = index as int;
                assert(0 <= witness < markings@.len());
                assert(!marking_id_cleared(markings@[witness], clearance@));
                assert(!markings_list_cleared(markings@, clearance@));
            }
            return false;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(marking_id_cleared(markings@[index as int], clearance@));
        }
        index = index.saturating_add(1_usize);
    }
    true
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    result == markings_cleared(
        opt_vec_ref_view(runtime_markings),
        opt_vec_ref_view(static_markings),
        clearance@,
    ),
))]
pub fn markings_are_cleared(
    runtime_markings: Option<&Vec<usize>>,
    static_markings: Option<&Vec<usize>>,
    clearance: &[bool],
) -> bool {
    let (Some(runtime), Some(static_ids)) = (runtime_markings, static_markings) else {
        return false;
    };
    marking_slice_cleared(runtime, clearance) && marking_slice_cleared(static_ids, clearance)
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    result == classify_field_spec(
        value,
        opt_vec_ref_view(runtime_markings),
        opt_vec_ref_view(static_markings),
        clearance@,
    ),
))]
pub fn classify_field<V>(
    value: Option<V>,
    runtime_markings: Option<&Vec<usize>>,
    static_markings: Option<&Vec<usize>>,
    clearance: &[bool],
) -> FieldPresence<V> {
    match value {
        None => FieldPresence::Absent,
        Some(v) => {
            if markings_are_cleared(runtime_markings, static_markings, clearance) {
                FieldPresence::Present(v)
            } else {
                FieldPresence::Withheld
            }
        }
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        forall|a: &V, b: &V| #[trigger] (*eq).requires((a, b)),
        forall|a: &V, b: &V, r: bool| #[trigger] (*eq).ensures((a, b), r) ==> r == (*a == *b),
    ensures
        result == match_equality_spec(deref_presence(*presence), *expected),
))]
pub fn match_equality<V, F: Fn(&V, &V) -> bool>(
    presence: &FieldPresence<&QueryValue<V>>,
    expected: &QueryValue<V>,
    eq: &F,
) -> bool {
    match presence {
        FieldPresence::Present(actual) => match actual {
            QueryValue::Null => matches!(expected, QueryValue::Null),
            QueryValue::NonNull(actual_val) => match expected {
                QueryValue::Null => false,
                QueryValue::NonNull(want_val) => eq(actual_val, want_val),
            },
        },
        FieldPresence::Absent | FieldPresence::Withheld => false,
    }
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        forall|a: &K, b: &K| #[trigger] (*key_eq).requires((a, b)),
        forall|a: &K, b: &K, r: bool|
            #[trigger] (*key_eq).ensures((a, b), r) ==> r == (*a == *b),
    ensures
        deref_presence(result) == row_field_presence(fields@, *key, clearance@),
))]
fn lookup_row_presence<'a, K, V, FK: Fn(&K, &K) -> bool>(
    fields: &'a [RowField<K, V>],
    key: &K,
    clearance: &[bool],
    key_eq: &FK,
) -> FieldPresence<&'a QueryValue<V>> {
    let mut index: usize = 0_usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= fields@.len(),
            forall|a: &K, b: &K| #[trigger] (*key_eq).requires((a, b)),
            forall|a: &K, b: &K, r: bool|
                #[trigger] (*key_eq).ensures((a, b), r) ==> r == (*a == *b),
            forall|i: int| 0 <= i < index as int ==> (#[trigger] fields@[i]).key != *key,
        decreases fields.len() - index,
    ))]
    while index < fields.len() {
        let Some(field) = fields.get(index) else {
            return FieldPresence::Absent;
        };
        if key_eq(&field.key, key) {
            let presence = classify_field(
                field.value.as_ref(),
                field.runtime_markings.as_ref(),
                field.static_markings.as_ref(),
                clearance,
            );
            #[cfg(verus_keep_ghost)]
            proof! {
                row_field_presence_from_index(fields@, *key, clearance@, index as int);
                let suffix = fields@.skip(index as int);
                assert(suffix.len() > 0);
                assert(suffix[0] == fields@[index as int]);
                assert(suffix[0].key == *key);
                assert(deref_presence(presence) == classify_field_spec(
                    field.value,
                    opt_seq_view(field.runtime_markings),
                    opt_seq_view(field.static_markings),
                    clearance@,
                ));
            }
            return presence;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(fields@[index as int].key != *key);
        }
        index = index.saturating_add(1_usize);
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        row_field_presence_from_index(fields@, *key, clearance@, fields@.len() as int);
        assert(fields@.skip(fields@.len() as int).len() == 0);
    }
    FieldPresence::Absent
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        forall|a: &K, b: &K| #[trigger] key_eq.requires((a, b)),
        forall|a: &K, b: &K, r: bool|
            #[trigger] key_eq.ensures((a, b), r) ==> r == (*a == *b),
        forall|a: &V, b: &V| #[trigger] val_eq.requires((a, b)),
        forall|a: &V, b: &V, r: bool|
            #[trigger] val_eq.ensures((a, b), r) ==> r == (*a == *b),
    ensures
        result == filter_matches_row_spec(fields@, filter@, clearance@),
))]
pub fn filter_matches_row<K, V, FK, FV>(
    fields: &[RowField<K, V>],
    filter: &[(K, QueryValue<V>)],
    clearance: &[bool],
    key_eq: FK,
    val_eq: FV,
) -> bool
where
    FK: Fn(&K, &K) -> bool,
    FV: Fn(&V, &V) -> bool,
{
    let mut index: usize = 0_usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= filter@.len(),
            forall|a: &K, b: &K| #[trigger] key_eq.requires((a, b)),
            forall|a: &K, b: &K, r: bool|
                #[trigger] key_eq.ensures((a, b), r) ==> r == (*a == *b),
            forall|a: &V, b: &V| #[trigger] val_eq.requires((a, b)),
            forall|a: &V, b: &V, r: bool|
                #[trigger] val_eq.ensures((a, b), r) ==> r == (*a == *b),
            forall|i: int| 0 <= i < index as int ==>
                match_equality_spec(
                    row_field_presence(fields@, (#[trigger] filter@[i]).0, clearance@),
                    filter@[i].1,
                ),
        decreases filter.len() - index,
    ))]
    while index < filter.len() {
        let Some(term) = filter.get(index) else {
            return false;
        };
        let presence = lookup_row_presence(fields, &term.0, clearance, &key_eq);
        if !match_equality(&presence, &term.1, &val_eq) {
            #[cfg(verus_keep_ghost)]
            proof! {
                let witness = index as int;
                assert(0 <= witness < filter@.len());
                assert(!match_equality_spec(
                    row_field_presence(fields@, filter@[witness].0, clearance@),
                    filter@[witness].1,
                ));
                assert(!filter_matches_row_spec(fields@, filter@, clearance@));
            }
            return false;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(match_equality_spec(
                row_field_presence(fields@, filter@[index as int].0, clearance@),
                filter@[index as int].1,
            ));
        }
        index = index.saturating_add(1_usize);
    }
    true
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    result@ == project_row_spec(fields@.reverse(), clearance@),
))]
fn project_reversed_row<K, V>(
    mut fields: Vec<RowField<K, V>>,
    clearance: &[bool],
) -> Vec<ProjectedField<K, V>> {
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost original = fields@;
    }
    let mut result = Vec::with_capacity(fields.len());
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            result@ + project_row_spec(fields@.reverse(), clearance@)
                == project_row_spec(original.reverse(), clearance@),
        decreases fields.len(),
    ))]
    while !fields.is_empty() {
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost old_remaining = fields@;
            let ghost old_result = result@;
        }
        let Some(field) = fields.pop() else {
            return result;
        };
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost popped = field;
        }
        let RowField {
            key,
            value,
            runtime_markings,
            static_markings,
        } = field;
        match classify_field(
            value,
            runtime_markings.as_ref(),
            static_markings.as_ref(),
            clearance,
        ) {
            FieldPresence::Present(shown) => {
                result.push(ProjectedField { key, value: shown });
            }
            FieldPresence::Absent | FieldPresence::Withheld => {}
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let head = old_remaining.reverse()[0];
            assert(head == popped);
            assert(old_remaining.reverse().drop_first() =~= fields@.reverse());
            project_row_head(old_remaining.reverse(), clearance@);
            if field_is_visible(head, clearance@) {
                let emitted = ProjectedField {
                    key: head.key,
                    value: head.value.unwrap(),
                };
                assert(project_row_spec(old_remaining.reverse(), clearance@)
                    == seq![emitted] + project_row_spec(fields@.reverse(), clearance@));
                assert(result@ =~= old_result + seq![emitted]);
            } else {
                assert(project_row_spec(old_remaining.reverse(), clearance@)
                    == project_row_spec(fields@.reverse(), clearance@));
                assert(result@ =~= old_result);
            }
            assert(old_result + project_row_spec(old_remaining.reverse(), clearance@)
                == project_row_spec(original.reverse(), clearance@));
            assert(result@ + project_row_spec(fields@.reverse(), clearance@)
                =~= old_result + project_row_spec(old_remaining.reverse(), clearance@));
        }
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(project_row_spec(fields@.reverse(), clearance@).len() == 0);
        assert(result@ =~= project_row_spec(original.reverse(), clearance@));
    }
    result
}

#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result => ensures
    result@ == project_row_spec(fields@, clearance@),
))]
pub fn project_row<K, V>(
    fields: Vec<RowField<K, V>>,
    clearance: &[bool],
) -> Vec<ProjectedField<K, V>> {
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost original = fields@;
    }
    let mut remaining = fields;
    let mut reversed: Vec<RowField<K, V>> = Vec::with_capacity(remaining.len());
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(remaining@ + reversed@.reverse() =~= original);
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            remaining@ + reversed@.reverse() == original,
        decreases remaining.len(),
    ))]
    while !remaining.is_empty() {
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost prev_remaining = remaining@;
            let ghost prev_reversed = reversed@;
        }
        let Some(field) = remaining.pop() else {
            return Vec::new();
        };
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost popped = field;
        }
        reversed.push(field);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(prev_remaining =~= remaining@ + seq![popped]);
            assert(reversed@ =~= prev_reversed + seq![popped]);
            assert(reversed@.reverse() =~= seq![popped] + prev_reversed.reverse());
            assert(remaining@ + reversed@.reverse()
                =~= prev_remaining + prev_reversed.reverse());
        }
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(remaining@.len() == 0);
        assert(reversed@.reverse() =~= original);
    }
    project_reversed_row(reversed, clearance)
}
