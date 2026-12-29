use std::collections::BTreeMap;

use norn_ir::RuntimeValue;

pub use super::query_match_core::{
    FieldPresence, ProjectedField, QueryValue, RowField, classify_field, filter_matches_row,
    marking_slice_cleared, markings_are_cleared, match_equality, project_row,
};

pub type RuntimeFilterTerm = (String, QueryValue<RuntimeValue>);
pub type ClassifiedFields = (Vec<RowField<String, RuntimeValue>>, Vec<bool>);

#[derive(Debug, Default)]
pub struct MarkingTable {
    ids: Vec<String>,
    index: BTreeMap<String, usize>,
}

impl MarkingTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ids: Vec::new(),
            index: BTreeMap::new(),
        }
    }

    pub fn intern(&mut self, id: &str) -> usize {
        if let Some(&slot) = self.index.get(id) {
            return slot;
        }
        let slot = self.ids.len();
        self.ids.push(id.to_owned());
        self.index.insert(id.to_owned(), slot);
        slot
    }

    pub fn encode_strs<'a>(&mut self, ids: impl IntoIterator<Item = &'a str>) -> Vec<usize> {
        ids.into_iter().map(|id| self.intern(id)).collect()
    }

    #[must_use]
    pub fn clearance_table(&self, mut permits: impl FnMut(&str) -> bool) -> Vec<bool> {
        self.ids.iter().map(|id| permits(id.as_str())).collect()
    }
}

#[must_use]
pub fn owned_runtime_query_value(value: RuntimeValue) -> QueryValue<RuntimeValue> {
    match value {
        RuntimeValue::Null => QueryValue::Null,
        RuntimeValue::Bool(_)
        | RuntimeValue::Number(_)
        | RuntimeValue::String(_)
        | RuntimeValue::Array(_)
        | RuntimeValue::Object(_) => QueryValue::NonNull(value),
    }
}

#[must_use]
pub fn into_runtime_value(value: QueryValue<RuntimeValue>) -> RuntimeValue {
    match value {
        QueryValue::Null => RuntimeValue::Null,
        QueryValue::NonNull(inner) => inner,
    }
}

#[must_use]
pub fn runtime_filter_terms(filter: &BTreeMap<String, RuntimeValue>) -> Vec<RuntimeFilterTerm> {
    filter
        .iter()
        .map(|(name, want)| (name.clone(), owned_runtime_query_value(want.clone())))
        .collect()
}

#[must_use]
pub fn filter_matches_runtime_terms(
    fields: &[RowField<String, RuntimeValue>],
    terms: &[RuntimeFilterTerm],
    clearance: &[bool],
) -> bool {
    filter_matches_row(
        fields,
        terms,
        clearance,
        |left, right| left == right,
        |left, right| left == right,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use norn_ir::RuntimeValue;

    use super::{
        FieldPresence, MarkingTable, ProjectedField, QueryValue, RowField, classify_field,
        filter_matches_runtime_terms, match_equality, owned_runtime_query_value, project_row,
        runtime_filter_terms,
    };

    #[test]
    fn absent_and_withheld_never_match_null_while_present_null_does() {
        let null_q = owned_runtime_query_value(RuntimeValue::Null);
        let text_q = owned_runtime_query_value(RuntimeValue::String("secret".to_owned()));
        let eq = |a: &RuntimeValue, b: &RuntimeValue| a == b;

        let empty = Vec::new();
        let marked = vec![0_usize];
        let oob = vec![5_usize];
        let denied = [false];
        let allowed = [true];

        let absent: FieldPresence<&QueryValue<RuntimeValue>> =
            classify_field(None, Some(&empty), Some(&empty), &allowed);
        let withheld_runtime = classify_field(Some(&text_q), Some(&marked), Some(&empty), &denied);
        let withheld_static = classify_field(Some(&null_q), Some(&empty), Some(&marked), &denied);
        let withheld_missing = classify_field(Some(&null_q), None, Some(&empty), &allowed);
        let withheld_oob = classify_field(Some(&null_q), Some(&oob), Some(&empty), &allowed);
        let present_null = classify_field(Some(&null_q), Some(&marked), Some(&empty), &allowed);
        let present_val = classify_field(Some(&text_q), Some(&marked), Some(&empty), &allowed);

        assert!(!match_equality(&absent, &null_q, &eq));
        assert!(!match_equality(&withheld_runtime, &null_q, &eq));
        assert!(!match_equality(&withheld_static, &null_q, &eq));
        assert!(!match_equality(&withheld_missing, &null_q, &eq));
        assert!(!match_equality(&withheld_oob, &null_q, &eq));
        assert!(!match_equality(&withheld_runtime, &text_q, &eq));
        assert!(match_equality(&present_null, &null_q, &eq));
        assert!(!match_equality(&present_val, &null_q, &eq));
        assert!(match_equality(&present_val, &text_q, &eq));
    }

    fn sample_row(secret: Option<RuntimeValue>) -> Vec<RowField<String, RuntimeValue>> {
        let mut fields = vec![
            RowField {
                key: "public".to_owned(),
                value: Some(owned_runtime_query_value(RuntimeValue::String(
                    "ok".to_owned(),
                ))),
                runtime_markings: Some(Vec::new()),
                static_markings: Some(Vec::new()),
            },
            RowField {
                key: "explicit_null".to_owned(),
                value: Some(owned_runtime_query_value(RuntimeValue::Null)),
                runtime_markings: Some(Vec::new()),
                static_markings: Some(Vec::new()),
            },
        ];
        if let Some(value) = secret {
            fields.push(RowField {
                key: "secret".to_owned(),
                value: Some(owned_runtime_query_value(value)),
                runtime_markings: Some(vec![0_usize]),
                static_markings: Some(Vec::new()),
            });
        }
        fields
    }

    #[test]
    fn projection_and_filter_match_obey_relational_non_interference() {
        let row_a = sample_row(Some(RuntimeValue::String("alpha".to_owned())));
        let row_b = sample_row(Some(RuntimeValue::Null));
        let row_c = sample_row(None);
        let denied = [false];

        for (filter, expected) in [
            (
                BTreeMap::from([("explicit_null".to_owned(), RuntimeValue::Null)]),
                true,
            ),
            (
                BTreeMap::from([("secret".to_owned(), RuntimeValue::Null)]),
                false,
            ),
            (
                BTreeMap::from([("absent".to_owned(), RuntimeValue::Null)]),
                false,
            ),
            (
                BTreeMap::from([("public".to_owned(), RuntimeValue::String("ok".to_owned()))]),
                true,
            ),
        ] {
            let terms = runtime_filter_terms(&filter);
            assert_eq!(
                filter_matches_runtime_terms(&row_a, &terms, &denied),
                expected
            );
            assert_eq!(
                filter_matches_runtime_terms(&row_b, &terms, &denied),
                expected
            );
            assert_eq!(
                filter_matches_runtime_terms(&row_c, &terms, &denied),
                expected
            );
        }

        let proj_a = project_row(row_a, &denied);
        let proj_b = project_row(row_b, &denied);
        let proj_c = project_row(row_c, &denied);
        assert_eq!(proj_a, proj_b);
        assert_eq!(proj_b, proj_c);
        assert_eq!(
            proj_a,
            vec![
                ProjectedField {
                    key: "public".to_owned(),
                    value: QueryValue::NonNull(RuntimeValue::String("ok".to_owned())),
                },
                ProjectedField {
                    key: "explicit_null".to_owned(),
                    value: QueryValue::Null,
                },
            ]
        );
    }

    #[test]
    fn marking_table_is_uncapped_and_preserves_clearance_past_sixty_four_markings() {
        let mut table_with_hidden = MarkingTable::new();
        let hidden_names: Vec<String> = (0_u32..70_u32).map(|i| format!("h.{i}")).collect();
        let hidden_ids = table_with_hidden.encode_strs(hidden_names.iter().map(String::as_str));
        let z_id_shifted = table_with_hidden.encode_strs(["allowed.m"]);
        let clearance_shifted = table_with_hidden.clearance_table(|id| id == "allowed.m");

        let mut table_plain = MarkingTable::new();
        let z_id_plain = table_plain.encode_strs(["allowed.m"]);
        let clearance_plain = table_plain.clearance_table(|id| id == "allowed.m");

        let row_with_hidden = vec![
            RowField {
                key: "a".to_owned(),
                value: Some(owned_runtime_query_value(RuntimeValue::Null)),
                runtime_markings: Some(hidden_ids),
                static_markings: Some(Vec::new()),
            },
            RowField {
                key: "z".to_owned(),
                value: Some(owned_runtime_query_value(RuntimeValue::Null)),
                runtime_markings: Some(z_id_shifted),
                static_markings: Some(Vec::new()),
            },
        ];
        let row_plain = vec![RowField {
            key: "z".to_owned(),
            value: Some(owned_runtime_query_value(RuntimeValue::Null)),
            runtime_markings: Some(z_id_plain),
            static_markings: Some(Vec::new()),
        }];

        let z_null = runtime_filter_terms(&BTreeMap::from([("z".to_owned(), RuntimeValue::Null)]));
        let a_null = runtime_filter_terms(&BTreeMap::from([("a".to_owned(), RuntimeValue::Null)]));
        assert!(filter_matches_runtime_terms(
            &row_with_hidden,
            &z_null,
            &clearance_shifted
        ));
        assert!(filter_matches_runtime_terms(
            &row_plain,
            &z_null,
            &clearance_plain
        ));
        assert!(!filter_matches_runtime_terms(
            &row_with_hidden,
            &a_null,
            &clearance_shifted
        ));
        assert_eq!(
            project_row(row_with_hidden, &clearance_shifted),
            project_row(row_plain, &clearance_plain)
        );
    }
}
