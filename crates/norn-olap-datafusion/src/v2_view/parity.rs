use std::collections::BTreeMap;
use std::sync::Arc;

use norn_checker::ifc::v2::lattice::LabelCatalog;
use norn_ir::v2::core::{CoreProgram, RulePayloadV3, RuleVersionV3};
use norn_ir::v2::label::LabelSet;
use norn_ir::v2::ty::{CoreType, IntRange, widest_decimal};
use norn_ir::v2::view::{
    AggFn, OrderSpec, SortDirection, ViewColumn, ViewIrV2, ViewPath, ViewValue, average_type,
};
use norn_ir::{
    MarkingId, MarkingIr, MarkingSeverity, MaskPolicy, ObjectTypeName, PropertyId, RuntimeObject,
    RuntimeValue, SliceDeclaration, SliceKey,
};
use norn_testkit::assert_hegel;
use norn_testkit::hegel::{TestCase, generators as gs};
use serde_json::json;

use super::{
    ArrowSnapshotBus, BusError, JsonViewRows, PagedView, RuntimePage, ViewError, charge_projection,
    closed_parts, mismatch, stored_decimal, view_table_labelled,
};
use crate::snapshot_bus::label_flows_to_in_catalog;

type Test = Result<(), Box<dyn std::error::Error>>;
type Answer = Result<JsonViewRows, ViewError>;

fn level(level: u8) -> LabelSet {
    LabelSet {
        level,
        ..LabelSet::default()
    }
}

fn int() -> CoreType {
    CoreType::Int(IntRange {
        lo: i64::MIN,
        hi: i64::MAX,
    })
}

fn amount() -> CoreType {
    CoreType::Decimal(Box::new(widest_decimal(2)))
}

fn optional(ty: CoreType) -> CoreType {
    CoreType::Option {
        inner: Box::new(ty),
    }
}

fn path(name: &str) -> ViewPath {
    ViewPath {
        hops: Vec::new(),
        property: PropertyId(name.into()),
    }
}

fn field(name: &str, ty: CoreType) -> ViewColumn {
    ViewColumn {
        name: name.into(),
        ty,
        value: ViewValue::Field { path: path(name) },
        currency_source: None,
    }
}

fn aggregate(name: &str, ty: CoreType, fun: AggFn, property: Option<&str>) -> ViewColumn {
    ViewColumn {
        name: name.into(),
        ty,
        value: ViewValue::Aggregate {
            fun,
            path: property.map(path),
        },
        currency_source: None,
    }
}

fn rule(program: CoreProgram, output: CoreType) -> RulePayloadV3 {
    RulePayloadV3 {
        rule_id: "sample.read".into(),
        rule_version: RuleVersionV3::V3,
        params: BTreeMap::new(),
        output,
        slice: vec![SliceDeclaration {
            name: "self".into(),
            object_type: ObjectTypeName("sample.Item".into()),
            key: SliceKey::TriggerObject,
            optional: false,
        }],
        program,
        bound: None,
        on_unknown: norn_ir::v2::closure::LawPolicy::ImplicitRefusal,
    }
}

fn predicate() -> RulePayloadV3 {
    rule(
        CoreProgram::direct_read("self", "keep", CoreType::Bool),
        CoreType::Bool,
    )
}

struct Case {
    view: ViewIrV2,
    columns: Vec<(String, CoreType, LabelSet)>,
    rows: Vec<RuntimeObject>,
    labels: Vec<LabelSet>,
    clearance: LabelSet,
    grants: BTreeMap<String, LabelSet>,
    catalog: Arc<LabelCatalog>,
}

impl Case {
    fn new(select: Vec<ViewColumn>, rows: Vec<RuntimeObject>) -> Self {
        Self {
            columns: select
                .iter()
                .map(|column| (column.name.clone(), column.ty.clone(), level(0)))
                .collect(),
            view: ViewIrV2 {
                view_id: "sample.items".into(),
                presentation: None,
                from: ObjectTypeName("sample.Item".into()),
                joins: Vec::new(),
                filter: None,
                group_by: Vec::new(),
                select,
                order_by: Vec::new(),
                default_limit: 10,
                max_limit: 50,
                access: None,
            },
            labels: vec![level(0); rows.len()],
            rows,
            clearance: level(0),
            grants: BTreeMap::new(),
            catalog: Arc::new(LabelCatalog::new([])),
        }
    }

    fn arrow(&self, limit: Option<u32>) -> Answer {
        let table = view_table_labelled(
            &self.view.from.0,
            self.labels.clone(),
            &self.columns,
            &self.rows,
        )?;
        let bus = ArrowSnapshotBus::scoped("scope", 0).with_catalog(Arc::clone(&self.catalog));
        bus.publish(17, &[table])?;
        let answer =
            bus.query_view_with_declassify(&self.view, &self.clearance, &self.grants, limit)?;
        Ok(JsonViewRows {
            rows: answer.json_rows()?,
            version: answer.version,
            label: answer.label,
        })
    }

    fn paged(&self, limit: Option<u32>, bound: usize) -> Result<PagedView<'_>, ViewError> {
        PagedView::new(
            &self.view,
            self.clearance.clone(),
            self.grants.clone(),
            limit,
            bound,
        )
    }

    fn direct(&self, limit: Option<u32>, chunk: usize) -> Answer {
        let mut query = self.paged(limit, 100)?;
        let rows: Vec<_> = self.rows.iter().zip(self.labels.iter().cloned()).collect();
        for part in rows
            .chunks(chunk)
            .chain(rows.is_empty().then_some(rows.as_slice()))
        {
            let page = RuntimePage::new(&self.view.from.0, self.columns.clone(), part.to_vec())?;
            query = query.consume_runtime("scope", 17, &page, Some(&self.catalog))?;
        }
        query.finish_json()
    }

    fn compare(&self, limit: Option<u32>) -> Answer {
        let expected = self.arrow(limit);
        let actual = self.direct(limit, self.rows.len().max(1));
        assert_eq!(actual, expected);
        if let (Ok(left), Ok(right)) = (&actual, &expected) {
            let bytes = |answer: &JsonViewRows| {
                serde_json::to_string(&answer.rows)
                    .map(String::into_bytes)
                    .map_err(|error| ViewError::Contract(error.to_string()))
            };
            assert_eq!(bytes(left)?, bytes(right)?);
            for chunk in [1, 2, 3] {
                assert_eq!(self.direct(limit, chunk), expected);
            }
        }
        actual
    }
}

#[test]
fn stored_decimal_matches_exact_coefficients_and_rendered_values() -> Test {
    for (literal, scale, coefficient, rendered) in [
        ("-12.34", 3, -12_340_i128, "-12.340"),
        ("7.5000", 2, 750, "7.50"),
        (
            "79228162514264337593543950335",
            0,
            79_228_162_514_264_337_593_543_950_335,
            "79228162514264337593543950335",
        ),
    ] {
        let value = norn_ir::RuntimeValue::from_json_text(literal)?;
        assert_eq!(stored_decimal(&value, scale), Some(coefficient));
        let ty = CoreType::Decimal(Box::new(widest_decimal(scale)));
        let case = Case::new(
            vec![field("price", ty)],
            vec![RuntimeObject::from([("price".into(), value)])],
        );
        assert_eq!(
            serde_json::to_value(case.compare(None)?.rows)?,
            json!([{"price":rendered}])
        );
    }
    let inexact = norn_ir::RuntimeValue::from_json_text("-1.235")?;
    assert_eq!(stored_decimal(&inexact, 2), None);
    let case = Case::new(
        vec![field("price", amount())],
        vec![RuntimeObject::from([("price".into(), inexact)])],
    );
    assert_eq!(
        case.compare(None),
        Err(mismatch("price", "a stored value of another type"))
    );
    Ok(())
}

#[test]
fn invalid_decimal_bounds_refuse_only_projected_non_null_values() -> Test {
    for (lo, hi) in [("bad", "2"), ("1", "1.999"), ("2", "1")] {
        let mut decimal = widest_decimal(2);
        decimal.lo = norn_ir::DecimalLiteral(lo.into());
        decimal.hi = norn_ir::DecimalLiteral(hi.into());
        let mut case = Case::new(
            vec![field(
                "price",
                optional(CoreType::Decimal(Box::new(decimal))),
            )],
            serde_json::from_str(r#"[{"keep":true,"price":null},{"keep":false,"price":1.25}]"#)?,
        );
        case.columns.push(("keep".into(), CoreType::Bool, level(0)));
        case.view.filter = Some(predicate());
        assert_eq!(
            serde_json::to_value(case.compare(None)?.rows)?,
            json!([{"price":null}])
        );
        case.view.filter = None;
        assert_eq!(
            case.compare(None),
            Err(mismatch(
                "price",
                "Dec(125, 2) does not fit its declared type"
            ))
        );
    }
    Ok(())
}

#[test]
fn stable_ties_nulls_and_temporal_values_cross_page_boundaries() -> Test {
    let mut case = Case::new(
        vec![
            field("id", int()),
            field("price", optional(amount())),
            field("day", optional(CoreType::Date)),
            field("at", optional(CoreType::Instant)),
        ],
        serde_json::from_str(
            r#"[
        {"id":1,"price":0.1,"keep":true,"at":"1970-01-01T02:59:59.000000001+03:00","day":"2024-02-29"},
        {"id":2,"price":3,"keep":true},
        {"id":3,"price":3.00,"keep":true},
        {"id":4,"price":3.0,"keep":true},
        {"id":5,"price":null,"keep":true},
        {"id":6,"price":4,"keep":false},
        {"id":7,"price":5,"keep":true,"day":"invalid"},
        {"id":8,"price":-792281625142643375935439503.35,"keep":true}
    ]"#,
        )?,
    );
    case.columns.push(("keep".into(), CoreType::Bool, level(0)));
    case.view.filter = Some(predicate());
    case.clearance = level(1);
    case.labels = vec![
        level(0),
        level(0),
        level(0),
        level(0),
        level(0),
        level(1),
        level(2),
        level(0),
    ];
    let unsorted = case.compare(None)?;
    assert_eq!(unsorted.label, level(1));
    assert_eq!(unsorted.version, 17);
    assert_eq!(
        serde_json::to_value(unsorted.rows.first())?,
        json!({"id":1,"price":"0.10","day":"2024-02-29","at":"1969-12-31T23:59:59.000000001Z"})
    );
    assert_eq!(
        unsorted.rows.last().and_then(|row| row.get("price")),
        Some(&json!("-792281625142643375935439503.35"))
    );
    case.compare(Some(2))?;
    case.view.order_by.push(OrderSpec {
        column: "price".into(),
        direction: SortDirection::Desc,
    });
    let best = case.compare(Some(2))?;
    assert_eq!(
        serde_json::to_value(best.rows)?,
        json!([
            {"id":2,"price":"3.00","at":null,"day":null},
            {"id":3,"price":"3.00","at":null,"day":null}
        ])
    );
    case.view.order_by.push(OrderSpec {
        column: "id".into(),
        direction: SortDirection::Asc,
    });
    for limit in 1..=8 {
        case.compare(Some(limit))?;
    }
    for asked in [0, 51] {
        assert_eq!(
            case.compare(Some(asked)),
            Err(ViewError::Limit { asked, max: 50 })
        );
    }
    Ok(())
}

#[test]
fn grouped_and_global_reductions_include_empty_and_all_null_groups() -> Test {
    let mut case = Case::new(
        vec![field("key", optional(int())), field("price", amount())],
        serde_json::from_str(
            r#"[{"key":2,"price":1.20},{"key":1,"price":0.01},{"key":2,"price":1.21},{"key":null,"price":0},{"key":1,"price":-0.01}]"#,
        )?,
    );
    case.view.group_by.push(PropertyId("key".into()));
    case.view.select = vec![
        field("key", optional(int())),
        aggregate("n", int(), AggFn::Count, None),
        aggregate("total", amount(), AggFn::Sum, Some("price")),
        aggregate(
            "mean",
            average_type(2, None).ok_or("average type")?,
            AggFn::Avg,
            Some("price"),
        ),
        aggregate("min", optional(int()), AggFn::Min, Some("key")),
        aggregate("max", optional(int()), AggFn::Max, Some("key")),
    ];
    case.view.order_by.push(OrderSpec {
        column: "n".into(),
        direction: SortDirection::Desc,
    });
    assert_eq!(
        serde_json::to_value(case.compare(None)?.rows)?,
        json!([
            {"key":1,"n":2,"total":"0.00","mean":"0.000000","min":1,"max":1},
            {"key":2,"n":2,"total":"2.41","mean":"1.205000","min":2,"max":2},
            {"key":null,"n":1,"total":"0.00","mean":"0.000000","min":null,"max":null}
        ])
    );
    case.compare(Some(1))?;
    let page = RuntimePage::new(
        &case.view.from.0,
        case.columns.clone(),
        case.rows.iter().zip(case.labels.iter().cloned()).collect(),
    )?;
    assert!(matches!(
        case.paged(None, 2)?
            .consume_runtime("scope", 17, &page, None),
        Err(ViewError::GroupLimit)
    ));
    case.view.group_by.clear();
    case.view.select.retain(|column| column.name != "key");
    case.rows.clear();
    case.labels.clear();
    assert_eq!(
        serde_json::to_value(case.compare(None)?.rows)?,
        json!([{"n":0,"total":"0.00","mean":null,"min":null,"max":null}])
    );
    case.view.select.retain(|column| column.name == "n");
    case.columns.clear();
    case.rows = vec![RuntimeObject::new(); 3];
    case.labels = vec![level(0), level(1), level(0)];
    assert_eq!(
        serde_json::to_value(case.compare(None)?.rows)?,
        json!([{"n":2}])
    );
    Ok(())
}

#[test]
fn stored_types_temporal_validation_and_predicate_errors_keep_priority() -> Test {
    let mut case = Case::new(
        vec![
            field("at", CoreType::Instant),
            field("day", CoreType::Date),
            field("price", amount()),
            field("keep", CoreType::Bool),
        ],
        serde_json::from_str(r#"[{"keep":false,"at":"bad","day":"2023-02-29","price":0.001}]"#)?,
    );
    case.view.filter = Some(predicate());
    assert_eq!(
        case.compare(None),
        Err(mismatch("price", "a stored value of another type"))
    );
    case.rows = serde_json::from_value(json!([{"keep":false,"at":"bad","day":"2023-02-29"}]))?;
    assert_eq!(case.compare(None), Err(mismatch("at", "invalid instant")));
    case.rows = serde_json::from_value(json!([{"keep":false,"day":"2023-02-29"}]))?;
    assert_eq!(
        case.compare(None),
        Err(mismatch("day", "invalid calendar date"))
    );
    case.rows = serde_json::from_value(json!([{"keep":true},{}]))?;
    case.labels.push(level(0));
    assert!(
        matches!(case.compare(None), Err(ViewError::Contract(detail)) if detail.contains("MissingRead"))
    );
    case.rows = serde_json::from_value(json!([{"keep":true},{"keep":false,"day":"bad"}]))?;
    assert_eq!(
        case.compare(None),
        Err(mismatch("day", "invalid calendar date"))
    );
    let mut decimal = widest_decimal(10);
    case.columns = vec![(
        "price".into(),
        CoreType::Decimal(Box::new(decimal.clone())),
        level(0),
    )];
    case.rows = serde_json::from_str(r#"[{"price":10000000000000000000000000000}]"#)?;
    case.labels.truncate(1);
    assert!(
        matches!(case.compare(None),Err(ViewError::Bus(BusError::Arrow(detail))) if detail.contains("exceeds precision 38"))
    );
    for scale in [39, 128] {
        decimal.scale = scale;
        case.columns = vec![(
            "price".into(),
            CoreType::Decimal(Box::new(decimal.clone())),
            level(0),
        )];
        case.rows = vec![RuntimeObject::new()];
        assert!(case.compare(None).is_err());
    }
    Ok(())
}

#[test]
fn computed_traps_are_observed_even_past_the_limit_but_only_after_filtering() -> Test {
    let mut case = Case::new(
        vec![
            field("keep", CoreType::Bool),
            field("price", amount()),
            field("count", int()),
        ],
        serde_json::from_str(
            r#"[{"keep":true,"price":5,"count":2},{"keep":false,"price":7,"count":0}]"#,
        )?,
    );
    let decimal = json!({"kind":"decimal","scale":2,"lo":"0.00","hi":"100.00"});
    let program = serde_json::from_value(json!({"params":[],"body":{"lets":[
        {"id":0,"ty":decimal,"op":{"kind":"read","path":{"alias":"self","property":"price"}}},
        {"id":1,"ty":{"kind":"int","lo":0,"hi":5},"op":{"kind":"read","path":{"alias":"self","property":"count"}}},
        {"id":2,"ty":decimal,"op":{"kind":"div","num":0,"den":1,"rounding":"half_even","scale":2}}
    ],"result":2}}))?;
    case.view.filter = Some(predicate());
    case.view.select = vec![ViewColumn {
        name: "unit".into(),
        ty: amount(),
        value: ViewValue::Computed {
            rule: Box::new(rule(program, amount())),
        },
        currency_source: None,
    }];
    assert_eq!(
        serde_json::to_value(case.compare(Some(1))?.rows)?,
        json!([{"unit":"2.50"}])
    );
    case.view.filter = None;
    assert_eq!(
        case.compare(Some(1)),
        Err(ViewError::Trap("DivByZero".into()))
    );
    Ok(())
}

#[test]
fn declassification_cannot_add_rows_or_lower_stored_columns() -> Test {
    let mut case = Case::new(
        vec![field("secret", CoreType::Bool)],
        serde_json::from_value(json!([{"secret":true},{"secret":false}]))?,
    );
    case.columns = vec![("secret".into(), CoreType::Bool, level(1))];
    let withheld = ViewError::Withheld(PropertyId("secret".into()));
    assert_eq!(case.compare(None), Err(withheld.clone()));
    case.grants.insert("release".into(), level(1));
    assert_eq!(case.compare(None), Err(withheld.clone()));
    let labels = BTreeMap::from([(PropertyId("secret".into()), level(1))]);
    let closed = closed_parts(
        &case.view,
        &labels,
        &case.clearance,
        &case.catalog,
        &case.grants,
    )?;
    assert!(closed.rows && closed.columns.contains("secret"));
    let program = serde_json::from_value(json!({"params":[],"body":{"lets":[
        {"id":0,"ty":{"kind":"bool"},"op":{"kind":"read","path":{"alias":"self","property":"secret"}}},
        {"id":1,"ty":{"kind":"bool"},"op":{"kind":"declassify","value":0,"rule":"release"}}
    ],"result":1}}))?;
    case.view.select = vec![ViewColumn {
        name: "flag".into(),
        ty: CoreType::Bool,
        value: ViewValue::Computed {
            rule: Box::new(rule(program, CoreType::Bool)),
        },
        currency_source: None,
    }];
    assert_eq!(
        closed_parts(
            &case.view,
            &labels,
            &case.clearance,
            &case.catalog,
            &case.grants
        )?,
        super::ClosedParts::default()
    );
    let lowered = case.compare(None)?;
    assert_eq!(lowered.label, level(0));
    assert_eq!(
        serde_json::to_value(lowered.rows)?,
        json!([{"flag":true},{"flag":false}])
    );
    case.labels = vec![level(0), level(1)];
    assert_eq!(case.compare(None), Err(withheld.clone()));
    case.labels = vec![level(0), level(0)];
    case.grants = BTreeMap::from([("another".into(), level(1))]);
    assert_eq!(case.compare(None), Err(withheld));
    Ok(())
}

#[test]
fn column_refusals_precede_row_errors_and_follow_footprint_order() -> Test {
    let mut case = Case::new(
        vec![field("z", CoreType::Date), field("a", CoreType::Date)],
        serde_json::from_value(json!([{"z":"bad","a":"bad"}]))?,
    );
    case.columns = vec![
        ("z".into(), CoreType::Date, level(2)),
        ("a".into(), CoreType::Date, level(1)),
    ];
    assert_eq!(
        case.compare(None),
        Err(ViewError::Withheld(PropertyId("a".into())))
    );
    case.grants.insert("release".into(), level(1));
    assert_eq!(
        case.compare(None),
        Err(ViewError::Withheld(PropertyId("z".into())))
    );
    case.grants.insert("release".into(), level(2));
    assert_eq!(
        case.compare(None),
        Err(ViewError::Withheld(PropertyId("z".into())))
    );
    case.columns.retain(|(name, _, _)| name == "a");
    assert_eq!(
        case.compare(None),
        Err(ViewError::Bus(BusError::UnknownColumn {
            table: "sample.Item".into(),
            column: "z".into()
        }))
    );
    Ok(())
}

#[test]
fn paged_scope_version_and_retention_refusals_match_arrow() -> Test {
    let case = Case::new(
        vec![field("id", int())],
        serde_json::from_value(json!([{"id":2},{"id":1}]))?,
    );
    let page = RuntimePage::new(
        &case.view.from.0,
        case.columns.clone(),
        case.rows.iter().zip(case.labels.iter().cloned()).collect(),
    )?;
    for (scope, version, bound, expected) in [
        (
            "other",
            17,
            10,
            ViewError::Contract("view scope changed".into()),
        ),
        (
            "scope",
            18,
            10,
            ViewError::Contract("view snapshot changed".into()),
        ),
        ("scope", 17, 3, ViewError::GroupLimit),
    ] {
        let query = case
            .paged(None, bound)?
            .consume_runtime("scope", 17, &page, None)?;
        let direct = query.consume_runtime(scope, version, &page, None).err();
        let bus = |key: &str, pin| -> Result<_, ViewError> {
            let bus = ArrowSnapshotBus::scoped(key, 0);
            bus.publish(
                pin,
                &[view_table_labelled(
                    &case.view.from.0,
                    case.labels.clone(),
                    &case.columns,
                    &case.rows,
                )?],
            )?;
            Ok(bus)
        };
        let arrow = case
            .paged(None, bound)?
            .consume(&bus("scope", 17)?)?
            .consume(&bus(scope, version)?)
            .err();
        assert_eq!(direct, arrow);
        assert_eq!(direct, Some(expected));
    }
    Ok(())
}

#[test]
fn projected_budget_matches_canonical_bytes_including_normalization_and_escapes() -> Test {
    let columns = vec![
        ("e\u{301}".into(), CoreType::JsonExt, level(0)),
        ("a\n".into(), CoreType::JsonExt, level(0)),
        ("hidden".into(), CoreType::Bool, level(1)),
    ];
    let rows: Vec<RuntimeObject> = serde_json::from_str(
        r#"[{},{"a\n":null,"hidden":true},{"e\u0301":[-0.12300,0,1.20,true,false,null,{"a":"e\u0301\t\n\u0001\\\""}],"a\n":"🙂","other":42}]"#,
    )?;
    let mut total = 0_u64;
    for row in &rows {
        let visible: BTreeMap<_, _> = row
            .iter()
            .filter(|(name, _)| matches!(name.as_str(), "e\u{301}" | "a\n"))
            .collect();
        total = total
            .checked_add(u64::try_from(
                norn_ir::canonical::canonical_json_of(&visible)?.len(),
            )?)
            .ok_or("overflow")?;
    }
    let input: Vec<_> = rows.iter().map(|row| (row, level(0))).collect();
    let mut short = total.checked_sub(1).ok_or("empty")?;
    assert_eq!(
        charge_projection(&mut total, &columns, &input, &level(0), None),
        Some(())
    );
    assert_eq!(total, 0);
    assert_eq!(
        charge_projection(&mut short, &columns, &input, &level(0), None),
        None
    );
    let collision: RuntimeObject = serde_json::from_str(r#"{"e\u0301":null,"é":true}"#)?;
    let mut fields = columns;
    fields.push(("é".into(), CoreType::Bool, level(0)));
    assert!(norn_ir::canonical::canonical_json_of(&collision).is_err());
    let mut remaining = 100;
    assert_eq!(
        charge_projection(
            &mut remaining,
            &fields,
            &[(&collision, level(0))],
            &level(0),
            None
        ),
        None
    );
    Ok(())
}

#[test]
fn catalog_hierarchy_and_unknown_markings_govern_text_and_row_labels() -> Test {
    let markings = ["contact", "contact.name", "other"].map(|id| MarkingIr {
        id: MarkingId(id.into()),
        label: id.into(),
        severity: MarkingSeverity::Low,
        category: "contact".into(),
        mask: MaskPolicy::Redacted {},
    });
    let text = optional(CoreType::Text { max_bytes: 64 });
    let mut case = Case::new(
        vec![field("name", text.clone())],
        serde_json::from_value(json!([
            {"name":"a much longer value"},{"name":"hidden"},{"name":"b"},{},{"name":"unknown"}
        ]))?,
    );
    case.catalog = Arc::new(LabelCatalog::new(&markings));
    let label = |id: &str| case.catalog.closed_label([&MarkingId(id.into())]);
    case.clearance = label("contact");
    let child = label("contact.name");
    case.columns = vec![("name".into(), text, child.clone())];
    case.labels = vec![
        level(0),
        label("other"),
        child.clone(),
        level(0),
        label("unknown"),
    ];
    let answer = case.compare(None)?;
    assert_eq!(answer.label, child);
    assert_eq!(
        serde_json::to_value(answer.rows)?,
        json!([{"name":"a much longer value"},{"name":"b"},{"name":null}])
    );
    case.clearance = level(0);
    assert_eq!(
        case.compare(None),
        Err(ViewError::Withheld(PropertyId("name".into())))
    );
    Ok(())
}

fn draw_label(tc: &TestCase, catalog: &LabelCatalog) -> LabelSet {
    let level_value = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let marking = match tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) {
        1 => Some("contact"),
        2 => Some("contact.name"),
        3 => Some("other"),
        4 => Some("unknown"),
        _ => None,
    };
    let base = marking.map_or_else(LabelSet::default, |id| {
        catalog.closed_label([&MarkingId(id.into())])
    });
    LabelSet {
        level: level_value,
        ..base
    }
}

fn draw_clearance(tc: &TestCase, catalog: &LabelCatalog) -> LabelSet {
    let level_value = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let marking = match tc.draw(gs::integers::<u8>().min_value(0).max_value(9)) {
        0..=2 => None,
        3..=5 => Some("contact"),
        6 | 7 => Some("contact.name"),
        8 => Some("other"),
        _ => Some("unknown"),
    };
    let base = marking.map_or_else(LabelSet::default, |id| {
        catalog.closed_label([&MarkingId(id.into())])
    });
    LabelSet {
        level: level_value,
        ..base
    }
}

fn draw_cleared_label(tc: &TestCase, catalog: &LabelCatalog, clearance: &LabelSet) -> LabelSet {
    let child = catalog.closed_label([&MarkingId("contact.name".into())]);
    match tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) {
        0 => level(0),
        1 => level(tc.draw(gs::integers::<u8>().min_value(0).max_value(clearance.level))),
        2 if label_flows_to_in_catalog(Some(catalog), &child, clearance) => LabelSet {
            level: tc.draw(gs::integers::<u8>().min_value(0).max_value(clearance.level)),
            ..child
        },
        _ => clearance.clone(),
    }
}

fn draw_biased_label(
    tc: &TestCase,
    catalog: &LabelCatalog,
    clearance: &LabelSet,
    cleared_out_of: u8,
) -> LabelSet {
    if tc.draw(gs::integers::<u8>().min_value(0).max_value(cleared_out_of)) == 0 {
        draw_label(tc, catalog)
    } else {
        draw_cleared_label(tc, catalog, clearance)
    }
}

fn elevated_label(catalog: &LabelCatalog, clearance: &LabelSet) -> LabelSet {
    if clearance.level < 2 {
        return LabelSet {
            level: clearance.level.saturating_add(1),
            ..clearance.clone()
        };
    }
    let other = catalog.closed_label([&MarkingId("other".into())]);
    if !label_flows_to_in_catalog(Some(catalog), &other, clearance) {
        return LabelSet {
            level: clearance.level,
            ..other
        };
    }
    let child = catalog.closed_label([&MarkingId("contact.name".into())]);
    LabelSet {
        level: clearance.level,
        ..child
    }
}

fn draw_row(tc: &TestCase, prices: &[RuntimeValue]) -> RuntimeObject {
    let mut row = RuntimeObject::new();
    let id = tc.draw(gs::integers::<i64>().min_value(0).max_value(5));
    row.insert("id".into(), RuntimeValue::from(id));
    let grp = match tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) {
        0 => RuntimeValue::Null,
        1 => RuntimeValue::from(-1_i64),
        2 => RuntimeValue::from(0_i64),
        _ => RuntimeValue::from(1_i64),
    };
    row.insert("grp".into(), grp);
    let price_index = tc.draw(
        gs::integers::<usize>()
            .min_value(0)
            .max_value(prices.len().saturating_sub(1)),
    );
    row.insert(
        "price".into(),
        prices
            .get(price_index)
            .cloned()
            .unwrap_or(RuntimeValue::Null),
    );
    let name = match tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) {
        0 => RuntimeValue::Null,
        1 => RuntimeValue::from(""),
        2 => RuntimeValue::from("a"),
        3 => RuntimeValue::from("b"),
        _ => RuntimeValue::from("longer"),
    };
    row.insert("name".into(), name);
    let day = match tc.draw(gs::integers::<u8>().min_value(0).max_value(19)) {
        0..=4 => RuntimeValue::Null,
        5..=12 => RuntimeValue::from("2024-02-29"),
        13..=18 => RuntimeValue::from("2024-03-01"),
        _ => RuntimeValue::from("invalid"),
    };
    row.insert("day".into(), day);
    row.insert("keep".into(), RuntimeValue::from(tc.draw(gs::booleans())));
    row.insert("secret".into(), RuntimeValue::from(tc.draw(gs::booleans())));
    row
}

fn draw_view_shape(
    tc: &TestCase,
    mode: u8,
    avg_ty: &CoreType,
    declassify_rule: &RulePayloadV3,
) -> (Vec<ViewColumn>, Vec<PropertyId>) {
    let text = optional(CoreType::Text { max_bytes: 64 });
    let day = optional(CoreType::Date);
    if mode == 0 {
        let mut select = Vec::new();
        let mut group_by = Vec::new();
        if tc.draw(gs::booleans()) {
            select.push(field("grp", optional(int())));
            group_by.push(PropertyId("grp".into()));
        }
        select.push(aggregate("n", int(), AggFn::Count, None));
        select.push(aggregate("total", amount(), AggFn::Sum, Some("price")));
        select.push(aggregate("mean", avg_ty.clone(), AggFn::Avg, Some("price")));
        select.push(aggregate("min_id", optional(int()), AggFn::Min, Some("id")));
        select.push(aggregate("max_id", optional(int()), AggFn::Max, Some("id")));
        return (select, group_by);
    }
    let mut select = vec![
        field("id", int()),
        field("grp", optional(int())),
        field("price", optional(amount())),
        field("name", text),
        field("day", day),
    ];
    if mode == 2 {
        select.push(ViewColumn {
            name: "flag".into(),
            ty: CoreType::Bool,
            value: ViewValue::Computed {
                rule: Box::new(declassify_rule.clone()),
            },
            currency_source: None,
        });
    } else if tc.draw(gs::booleans()) {
        select.push(field("secret", CoreType::Bool));
    }
    (select, Vec::new())
}

struct GeneratedCase {
    case: Case,
    limit: Option<u32>,
    chunk: usize,
    mode: u8,
    secret_label: LabelSet,
}

fn draw_columns(
    tc: &TestCase,
    catalog: &LabelCatalog,
    clearance: &LabelSet,
    secret_label: LabelSet,
) -> Vec<(String, CoreType, LabelSet)> {
    vec![
        (
            "id".into(),
            int(),
            draw_biased_label(tc, catalog, clearance, 11),
        ),
        (
            "grp".into(),
            optional(int()),
            draw_biased_label(tc, catalog, clearance, 11),
        ),
        (
            "price".into(),
            optional(amount()),
            draw_biased_label(tc, catalog, clearance, 11),
        ),
        (
            "name".into(),
            optional(CoreType::Text { max_bytes: 64 }),
            draw_biased_label(tc, catalog, clearance, 11),
        ),
        (
            "day".into(),
            optional(CoreType::Date),
            draw_biased_label(tc, catalog, clearance, 11),
        ),
        (
            "keep".into(),
            CoreType::Bool,
            draw_biased_label(tc, catalog, clearance, 11),
        ),
        ("secret".into(), CoreType::Bool, secret_label),
    ]
}

fn draw_case(
    tc: &TestCase,
    catalog: &Arc<LabelCatalog>,
    prices: &[RuntimeValue],
    avg_ty: &CoreType,
    declassify_rule: &RulePayloadV3,
) -> GeneratedCase {
    let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(2));
    let clearance = draw_clearance(tc, catalog);
    let (select, group_by) = draw_view_shape(tc, mode, avg_ty, declassify_rule);
    let row_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(10));
    let rows = (0..row_count).map(|_| draw_row(tc, prices)).collect();
    let mut case = Case::new(select, rows);
    case.catalog = Arc::clone(catalog);
    let secret_label = if mode == 2 && tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) > 0 {
        elevated_label(catalog, &clearance)
    } else {
        draw_biased_label(tc, catalog, &clearance, 3)
    };
    case.columns = draw_columns(tc, catalog, &clearance, secret_label.clone());
    let row_bias = if mode == 2 { 6 } else { 2 };
    case.labels = (0..row_count)
        .map(|_| draw_biased_label(tc, catalog, &clearance, row_bias))
        .collect();
    case.clearance = clearance;
    if mode == 2 && tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) > 0 {
        case.grants.insert("release".into(), secret_label.clone());
    } else if tc.draw(gs::booleans()) {
        case.grants
            .insert("release".into(), draw_label(tc, catalog));
    }
    if tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) == 0 {
        case.grants
            .insert("another".into(), draw_label(tc, catalog));
    }
    case.view.group_by = group_by;
    if tc.draw(gs::booleans()) {
        case.view.filter = Some(predicate());
    }
    let order_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(2));
    let max_col = case.view.select.len().saturating_sub(1);
    for _ in 0..order_count {
        let col_index = tc.draw(gs::integers::<usize>().min_value(0).max_value(max_col));
        if let Some(column) = case.view.select.get(col_index) {
            let direction = if tc.draw(gs::booleans()) {
                SortDirection::Asc
            } else {
                SortDirection::Desc
            };
            case.view.order_by.push(OrderSpec {
                column: column.name.clone(),
                direction,
            });
        }
    }
    let limit = match tc.draw(gs::integers::<u8>().min_value(0).max_value(19)) {
        0 => Some(0),
        1 => Some(51),
        2..=5 => None,
        6..=8 => Some(1),
        _ => Some(tc.draw(gs::integers::<u32>().min_value(2).max_value(12))),
    };
    let chunk = tc.draw(gs::integers::<usize>().min_value(1).max_value(12));
    GeneratedCase {
        case,
        limit,
        chunk,
        mode,
        secret_label,
    }
}

#[test]
fn generated_direct_views_match_arrow_across_access_order_limit_and_chunks() -> Test {
    let markings = ["contact", "contact.name", "other"].map(|id| MarkingIr {
        id: MarkingId(id.into()),
        label: id.into(),
        severity: MarkingSeverity::Low,
        category: "contact".into(),
        mask: MaskPolicy::Redacted {},
    });
    let catalog = Arc::new(LabelCatalog::new(&markings));
    let prices = [
        RuntimeValue::Null,
        RuntimeValue::from_json_text("-1.25")?,
        RuntimeValue::from_json_text("0.00")?,
        RuntimeValue::from_json_text("1.25")?,
        RuntimeValue::from_json_text("3.00")?,
        RuntimeValue::from_json_text("3.0")?,
    ];
    let avg_ty = average_type(2, None).ok_or("average type")?;
    let program = serde_json::from_value(json!({"params":[],"body":{"lets":[
        {"id":0,"ty":{"kind":"bool"},"op":{"kind":"read","path":{"alias":"self","property":"secret"}}},
        {"id":1,"ty":{"kind":"bool"},"op":{"kind":"declassify","value":0,"rule":"release"}}
    ],"result":1}}))?;
    let declassify_rule = rule(program, CoreType::Bool);
    let mut ok_non_empty = 0_u32;
    let mut hidden_rows_ok = 0_u32;
    let mut declassified_ok = 0_u32;
    let mut grouped_ok = 0_u32;
    let mut withheld_err = 0_u32;
    assert_hegel(1024, |tc| {
        let generated = draw_case(&tc, &catalog, &prices, &avg_ty, &declassify_rule);
        let expected = generated.case.compare(generated.limit);
        let chunked = generated.case.direct(generated.limit, generated.chunk);
        match &expected {
            Ok(answer) => {
                assert_eq!(chunked, expected);
                if !answer.rows.is_empty() {
                    ok_non_empty = ok_non_empty.saturating_add(1);
                }
                if generated.case.labels.iter().any(|label| {
                    !label_flows_to_in_catalog(
                        Some(&generated.case.catalog),
                        label,
                        &generated.case.clearance,
                    )
                }) {
                    hidden_rows_ok = hidden_rows_ok.saturating_add(1);
                }
                if generated.mode == 2
                    && !label_flows_to_in_catalog(
                        Some(&generated.case.catalog),
                        &generated.secret_label,
                        &generated.case.clearance,
                    )
                {
                    declassified_ok = declassified_ok.saturating_add(1);
                }
                if generated.mode == 0 {
                    grouped_ok = grouped_ok.saturating_add(1);
                }
            }
            Err(error) => {
                assert!(chunked.is_err());
                if matches!(error, ViewError::Withheld(_)) {
                    withheld_err = withheld_err.saturating_add(1);
                }
            }
        }
    });
    assert!(ok_non_empty > 0);
    assert!(hidden_rows_ok > 0);
    assert!(declassified_ok > 0);
    assert!(grouped_ok > 0);
    assert!(withheld_err > 0);
    Ok(())
}
