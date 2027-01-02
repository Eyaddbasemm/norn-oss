use super::super::programs::{arm, bin, dec, div_op, env, int, ite, list_of, opt, row, un, v};
use norn_core::{
    Dec, EvalExit, ReadSet, ValidatedInputs, Value, admit_core, eval, eval_batch, eval_batch_bound,
    eval_reference,
};
use norn_ir::Rounding;
use norn_ir::v2::core::{
    BinOp, Block, CoreProgram, Let, ListQuery, Literal, Op, Param, ReadPath, ReadSource, UnOp,
};
use norn_ir::v2::idx::{Idx, IdxVec, ParamId, ValueId};
use norn_ir::v2::matching::{HitPolicyV3, MatchTable, Pat};
use norn_ir::v2::ty::CoreType;
use norn_testkit::hegel::generators as gs;
use norn_testkit::hegel::{Hegel, Settings};
use std::collections::{BTreeMap, BTreeSet};

fn bind(id: u32, ty: CoreType, op: Op) -> Let {
    Let { id: v(id), ty, op }
}

fn param_op(index: u32) -> Op {
    Op::Param {
        param: ParamId::from_raw(index),
    }
}

fn named_path(prefix: &str, idx: usize) -> ReadPath {
    row(&format!("{prefix}{idx:03}"))
}

fn read_paths_of(set: &ReadSet) -> (BTreeSet<ReadPath>, BTreeSet<ReadPath>) {
    let mut reads = BTreeSet::new();
    let mut exists = BTreeSet::new();
    for fp in set.by_source.values() {
        reads.extend(fp.reads.iter().cloned());
        exists.extend(fp.exists.iter().cloned());
    }
    (reads, exists)
}

struct FootprintCase {
    program: CoreProgram,
    pref_reads: BTreeSet<ReadPath>,
    pref_exists: BTreeSet<ReadPath>,
    out_reads: BTreeSet<ReadPath>,
    out_exists: BTreeSet<ReadPath>,
}

fn build_footprint_case(
    read_count: usize,
    exists_count: usize,
    base_id: u32,
    with_trap: bool,
) -> FootprintCase {
    let wide = int(-1_000_000, 1_000_000);
    let mut params = IdxVec::new();
    params
        .push(Param {
            name: "items".into(),
            ty: list_of(int(0, 10), 4),
        })
        .unwrap();

    let mut next_id = base_id;
    let mut fresh = || -> ValueId {
        let id = v(next_id);
        next_id = next_id.saturating_add(1);
        id
    };

    let mut lets = Vec::new();
    let list_id = fresh();
    lets.push(Let {
        id: list_id,
        ty: list_of(int(0, 10), 4),
        op: param_op(0),
    });

    let mut read_ids = Vec::with_capacity(read_count);
    let mut pref_reads = BTreeSet::new();
    let mut out_reads = BTreeSet::new();
    for i in 0..read_count {
        let p = named_path("r", i);
        pref_reads.insert(p.clone());
        let id = fresh();
        lets.push(Let {
            id,
            ty: int(0, 100),
            op: Op::Read { path: p },
        });
        read_ids.push(id);
    }

    let mut exists_ids = Vec::with_capacity(exists_count);
    let mut pref_exists = BTreeSet::new();
    let mut out_exists = BTreeSet::new();
    for i in 0..exists_count {
        let p = named_path("e", i);
        pref_exists.insert(p.clone());
        let id = fresh();
        lets.push(Let {
            id,
            ty: CoreType::Bool,
            op: Op::Exists { path: p },
        });
        exists_ids.push(id);
    }

    let init_id = fresh();
    lets.push(Let {
        id: init_id,
        ty: wide.clone(),
        op: Op::Const {
            value: Literal::Int(0),
        },
    });

    let acc_id = fresh();
    let elem_id = fresh();
    let mut step_lets = Vec::new();
    let mut cur = acc_id;

    if read_count > 0 {
        let last = read_count.saturating_sub(1);
        let live: BTreeSet<usize> = [0, read_count >> 1, last, 63.min(last), 64.min(last)]
            .into_iter()
            .filter(|&i| read_count <= 2 || i != 1)
            .collect();
        for i in live {
            out_reads.insert(named_path("r", i));
            let next = fresh();
            step_lets.push(Let {
                id: next,
                ty: wide.clone(),
                op: bin(BinOp::Add, cur, read_ids[i]),
            });
            cur = next;
        }
    }

    if exists_count > 0 {
        let last = exists_count.saturating_sub(1);
        let live_e: BTreeSet<usize> = [0, last, 63.min(last), 64.min(last)]
            .into_iter()
            .filter(|&i| exists_count <= 2 || i != 1)
            .collect();
        for i in live_e {
            out_exists.insert(named_path("e", i));
            let branch = fresh();
            let one = fresh();
            let zero = fresh();
            step_lets.push(Let {
                id: branch,
                ty: int(0, 1),
                op: ite(
                    exists_ids[i],
                    Block {
                        lets: vec![Let {
                            id: one,
                            ty: int(1, 1),
                            op: Op::Const {
                                value: Literal::Int(1),
                            },
                        }],
                        result: one,
                    },
                    Block {
                        lets: vec![Let {
                            id: zero,
                            ty: int(0, 0),
                            op: Op::Const {
                                value: Literal::Int(0),
                            },
                        }],
                        result: zero,
                    },
                ),
            });
            let next = fresh();
            step_lets.push(Let {
                id: next,
                ty: wide.clone(),
                op: bin(BinOp::Add, cur, branch),
            });
            cur = next;
        }
    }

    if with_trap && read_count >= 2 {
        out_reads.insert(named_path("r", 1));
        let tight = fresh();
        step_lets.push(Let {
            id: tight,
            ty: int(0, 10),
            op: bin(BinOp::Add, read_ids[1], elem_id),
        });
    }

    let add_elem = fresh();
    step_lets.push(Let {
        id: add_elem,
        ty: wide.clone(),
        op: bin(BinOp::Add, cur, elem_id),
    });

    let fold_id = fresh();
    lets.push(Let {
        id: fold_id,
        ty: wide,
        op: Op::Fold {
            list: list_id,
            init: init_id,
            acc: acc_id,
            elem: elem_id,
            step: Block {
                lets: step_lets,
                result: add_elem,
            },
        },
    });

    FootprintCase {
        program: CoreProgram {
            params,
            tables: IdxVec::new(),
            body: Block {
                lets,
                result: fold_id,
            },
        },
        pref_reads,
        pref_exists,
        out_reads,
        out_exists,
    }
}

#[test]
fn footprint_bitset_matches_reference_across_inline_and_spill() {
    Hegel::new(|tc| {
        let read_count = tc.draw(gs::sampled_from(vec![0_usize, 1, 63, 64, 65, 130]));
        let exists_count = tc.draw(gs::sampled_from(vec![0_usize, 1, 63, 64, 65, 130]));
        let base_id = tc.draw(gs::sampled_from(vec![0_u32, 50_000]));
        let with_trap = tc.draw(gs::booleans());

        let case = build_footprint_case(read_count, exists_count, base_id, with_trap);
        let core = admit_core(
            case.program,
            &norn_core::CoreEnv {
                aliases: BTreeMap::from([("row".into(), ReadSource::Snapshot)]),
                budget: 1_000_000,
            },
        )
        .unwrap();

        let (pref_reads, pref_exists) = read_paths_of(&core.footprints().prefetch);
        let (out_reads, out_exists) = read_paths_of(&core.footprints().output);
        assert_eq!(pref_reads, case.pref_reads);
        assert_eq!(pref_exists, case.pref_exists);
        assert_eq!(out_reads, case.out_reads);
        assert_eq!(out_exists, case.out_exists);

        let mut reads_map = BTreeMap::new();
        for i in 0..read_count {
            reads_map.insert(named_path("r", i), Value::Int(1));
        }
        for i in 0..exists_count {
            if i.is_multiple_of(2) {
                reads_map.insert(named_path("e", i), Value::Bool(true));
            }
        }
        let inputs = ValidatedInputs::new(
            &core,
            vec![Value::List(vec![Value::Int(1), Value::Int(2)])],
            reads_map,
        )
        .unwrap();
        let report = eval(&core, &inputs).unwrap();
        assert_eq!(report, eval_reference(&core, &inputs, u64::MAX).unwrap());
        assert!(core.footprints().prefetch.covers(&report.executed_reads));
    })
    .settings(
        Settings::new()
            .test_cases(120)
            .derandomize(true)
            .database(None),
    )
    .run();
}

fn build_columnar_program(cmp_op: BinOp) -> CoreProgram {
    let wide = int(-10_000, 10_000);
    let narrow = int(-500, 500);
    let dty = dec(2, "-10000.00", "10000.00", Some(Rounding::HalfEven));
    let mut params = IdxVec::new();
    params
        .push(Param {
            name: "x".into(),
            ty: wide.clone(),
        })
        .unwrap();
    params
        .push(Param {
            name: "y".into(),
            ty: wide.clone(),
        })
        .unwrap();
    params
        .push(Param {
            name: "dx".into(),
            ty: dty.clone(),
        })
        .unwrap();
    params
        .push(Param {
            name: "dy".into(),
            ty: dty.clone(),
        })
        .unwrap();

    CoreProgram {
        params,
        tables: IdxVec::new(),
        body: Block {
            lets: vec![
                bind(0, wide.clone(), param_op(0)),
                bind(1, wide.clone(), param_op(1)),
                bind(2, dty.clone(), param_op(2)),
                bind(3, dty.clone(), param_op(3)),
                bind(4, CoreType::Bool, Op::Exists { path: row("flag") }),
                bind(5, wide.clone(), Op::Read { path: row("bias") }),
                bind(6, wide.clone(), bin(BinOp::Add, v(0), v(0))),
                bind(7, wide.clone(), bin(BinOp::Sub, v(6), v(1))),
                bind(8, narrow, bin(BinOp::Mul, v(0), v(1))),
                bind(9, wide.clone(), bin(BinOp::Min, v(7), v(5))),
                bind(10, wide.clone(), bin(BinOp::Max, v(9), v(1))),
                bind(11, wide.clone(), un(UnOp::Neg, v(10))),
                bind(12, wide.clone(), un(UnOp::Abs, v(11))),
                bind(13, CoreType::Bool, bin(cmp_op, v(12), v(5))),
                bind(14, CoreType::Bool, bin(cmp_op, v(12), v(12))),
                bind(15, dty.clone(), bin(BinOp::Add, v(2), v(3))),
                bind(16, dty.clone(), bin(BinOp::Sub, v(15), v(2))),
                bind(17, dty.clone(), bin(BinOp::Mul, v(16), v(3))),
                bind(18, dty.clone(), bin(BinOp::Min, v(17), v(2))),
                bind(19, dty.clone(), bin(BinOp::Max, v(18), v(3))),
                bind(20, dty.clone(), un(UnOp::Neg, v(19))),
                bind(21, dty.clone(), un(UnOp::Abs, v(20))),
                bind(22, CoreType::Bool, bin(cmp_op, v(21), v(3))),
                bind(23, dty.clone(), bin(BinOp::Add, v(12), v(21))),
                bind(24, CoreType::Bool, bin(BinOp::And, v(13), v(14))),
                bind(25, CoreType::Bool, bin(BinOp::Or, v(24), v(22))),
                bind(
                    26,
                    dty.clone(),
                    ite(
                        v(4),
                        Block {
                            lets: vec![
                                bind(27, dty.clone(), div_op(v(23), v(3), Rounding::HalfEven, 2)),
                                bind(28, dty.clone(), bin(BinOp::Add, v(27), v(8))),
                            ],
                            result: v(28),
                        },
                        Block {
                            lets: vec![bind(
                                29,
                                dty,
                                ite(
                                    v(25),
                                    Block {
                                        lets: vec![bind(30, wide, bin(BinOp::Add, v(0), v(5)))],
                                        result: v(30),
                                    },
                                    Block {
                                        lets: vec![bind(
                                            31,
                                            int(-10_000, 10_000),
                                            bin(BinOp::Sub, v(1), v(5)),
                                        )],
                                        result: v(31),
                                    },
                                ),
                            )],
                            result: v(29),
                        },
                    ),
                ),
            ],
            result: v(26),
        },
    }
}

#[test]
fn columnar_batch_matches_reference_across_chunks_aliasing_and_traps() {
    Hegel::new(|tc| {
        let batch_len = tc.draw(gs::sampled_from(vec![
            1_usize, 3, 4, 7, 8, 16, 63, 64, 65, 72,
        ]));
        let seed = tc.draw(gs::integers::<u64>());
        let cmp_op = tc.draw(gs::sampled_from(vec![
            BinOp::Eq,
            BinOp::Ne,
            BinOp::Lt,
            BinOp::Le,
            BinOp::Gt,
            BinOp::Ge,
        ]));

        let core = admit_core(build_columnar_program(cmp_op), &env(100_000)).unwrap();
        let bound = core.bind_proven_elision();

        let mut rows = Vec::with_capacity(batch_len);
        let mut expected = Vec::with_capacity(batch_len);
        let mut state = seed;
        let mut next_u64 = || -> u64 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            state
        };

        for idx in 0..batch_len {
            let x = i64::try_from(next_u64().checked_rem(61).unwrap_or(0))
                .unwrap()
                .saturating_sub(30);
            let y = i64::try_from(next_u64().checked_rem(61).unwrap_or(0))
                .unwrap()
                .saturating_sub(30);
            let dx = Dec::new(i128::from(x.saturating_mul(17)), 2).unwrap();
            let dy_raw = if idx.is_multiple_of(7) {
                0_i128
            } else {
                i128::from(y.saturating_mul(13).saturating_add(1))
            };
            let dy = Dec::new(dy_raw, 2).unwrap();
            let mut reads = BTreeMap::from([(row("bias"), Value::Int(x.saturating_add(y)))]);
            if idx.is_multiple_of(2) {
                reads.insert(row("flag"), Value::Bool(true));
            }
            let input = ValidatedInputs::new(
                &core,
                vec![Value::Int(x), Value::Int(y), Value::Dec(dx), Value::Dec(dy)],
                reads,
            )
            .unwrap();
            expected.push(eval_reference(&core, &input, u64::MAX).unwrap());
            rows.push(input);
        }

        assert_eq!(eval_batch(&core, &rows).unwrap(), expected);
        assert_eq!(eval_batch_bound(&core, &rows, &bound).unwrap(), expected);
    })
    .settings(
        Settings::new()
            .test_cases(80)
            .derandomize(true)
            .database(None),
    )
    .run();
}

struct ConcatBuilder {
    next_id: u32,
    lets: Vec<Let>,
    tables: IdxVec<norn_ir::v2::idx::TableId, MatchTable>,
}

impl ConcatBuilder {
    fn fresh(&mut self) -> ValueId {
        let id = v(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn finish_mode(
        &mut self,
        mode: u8,
        l_ty: &CoreType,
        elem_ty: CoreType,
        (cur, saved_mid): (ValueId, ValueId),
        (p_piece, p_flag, p_groups): (ValueId, ValueId, ValueId),
    ) -> ValueId {
        match mode {
            0 | 1 => cur,
            2 => {
                let then_res = self.fresh();
                let else_res = self.fresh();
                let if_id = self.fresh();
                self.lets.push(Let {
                    id: if_id,
                    ty: l_ty.clone(),
                    op: ite(
                        p_flag,
                        Block {
                            lets: vec![Let {
                                id: then_res,
                                ty: l_ty.clone(),
                                op: Op::ListConcat {
                                    lhs: cur,
                                    rhs: saved_mid,
                                },
                            }],
                            result: then_res,
                        },
                        Block {
                            lets: vec![Let {
                                id: else_res,
                                ty: l_ty.clone(),
                                op: Op::ListConcat {
                                    lhs: saved_mid,
                                    rhs: p_piece,
                                },
                            }],
                            result: else_res,
                        },
                    ),
                });
                if_id
            }
            3 => {
                let acc = self.fresh();
                let elem = self.fresh();
                let step_cat = self.fresh();
                let fold_id = self.fresh();
                self.lets.push(Let {
                    id: fold_id,
                    ty: l_ty.clone(),
                    op: Op::Fold {
                        list: p_piece,
                        init: cur,
                        acc,
                        elem,
                        step: Block {
                            lets: vec![Let {
                                id: step_cat,
                                ty: l_ty.clone(),
                                op: Op::ListConcat {
                                    lhs: acc,
                                    rhs: saved_mid,
                                },
                            }],
                            result: step_cat,
                        },
                    },
                });
                fold_id
            }
            4 => {
                let arm_t = self.fresh();
                let arm_f = self.fresh();
                let mut arms = IdxVec::new();
                arms.push(arm(
                    Pat::Bool { value: true },
                    None,
                    Block {
                        lets: vec![Let {
                            id: arm_t,
                            ty: l_ty.clone(),
                            op: Op::ListConcat {
                                lhs: cur,
                                rhs: saved_mid,
                            },
                        }],
                        result: arm_t,
                    },
                ))
                .unwrap();
                arms.push(arm(
                    Pat::Bool { value: false },
                    None,
                    Block {
                        lets: vec![Let {
                            id: arm_f,
                            ty: l_ty.clone(),
                            op: Op::ListConcat {
                                lhs: saved_mid,
                                rhs: cur,
                            },
                        }],
                        result: arm_f,
                    },
                ))
                .unwrap();
                let table = self
                    .tables
                    .push(MatchTable {
                        hit_policy: HitPolicyV3::First,
                        columns: vec![CoreType::Bool],
                        arms,
                    })
                    .unwrap();
                let match_id = self.fresh();
                self.lets.push(Let {
                    id: match_id,
                    ty: l_ty.clone(),
                    op: Op::Match {
                        table,
                        scrutinees: vec![p_flag],
                    },
                });
                match_id
            }
            5 => {
                let elem = self.fresh();
                let zero = self.fresh();
                let at_id = self.fresh();
                let agree_id = self.fresh();
                self.lets.push(Let {
                    id: agree_id,
                    ty: CoreType::Bool,
                    op: Op::AgreeBy {
                        list: p_groups,
                        fields: vec!["g".into()],
                        elem,
                        step: Block {
                            lets: vec![
                                Let {
                                    id: zero,
                                    ty: int(0, 10),
                                    op: Op::Const {
                                        value: Literal::Int(0),
                                    },
                                },
                                Let {
                                    id: at_id,
                                    ty: opt(elem_ty),
                                    op: Op::ListQuery {
                                        list: saved_mid,
                                        query: ListQuery::At { index: zero },
                                    },
                                },
                            ],
                            result: at_id,
                        },
                    },
                });
                let res_id = self.fresh();
                let c1 = self.fresh();
                let c2 = self.fresh();
                self.lets.push(Let {
                    id: res_id,
                    ty: l_ty.clone(),
                    op: ite(
                        agree_id,
                        Block {
                            lets: vec![Let {
                                id: c1,
                                ty: l_ty.clone(),
                                op: Op::ListConcat {
                                    lhs: cur,
                                    rhs: p_piece,
                                },
                            }],
                            result: c1,
                        },
                        Block {
                            lets: vec![Let {
                                id: c2,
                                ty: l_ty.clone(),
                                op: Op::ListConcat {
                                    lhs: p_piece,
                                    rhs: cur,
                                },
                            }],
                            result: c2,
                        },
                    ),
                });
                res_id
            }
            _ => saved_mid,
        }
    }
}

fn build_concat_program(chain_len: usize, mode: u8) -> CoreProgram {
    let elem_ty = int(-100, 100);
    let l_ty = list_of(elem_ty.clone(), 256);
    let rec_ty = CoreType::Record {
        members: BTreeMap::from([("g".into(), elem_ty.clone())]),
    };

    let mut params = IdxVec::new();
    params
        .push(Param {
            name: "base".into(),
            ty: l_ty.clone(),
        })
        .unwrap();
    params
        .push(Param {
            name: "piece".into(),
            ty: list_of(elem_ty.clone(), 4),
        })
        .unwrap();
    params
        .push(Param {
            name: "flag".into(),
            ty: CoreType::Bool,
        })
        .unwrap();
    params
        .push(Param {
            name: "groups".into(),
            ty: list_of(rec_ty.clone(), 4),
        })
        .unwrap();

    let mut b = ConcatBuilder {
        next_id: 0,
        lets: Vec::new(),
        tables: IdxVec::new(),
    };
    let p_base = b.fresh();
    b.lets.push(Let {
        id: p_base,
        ty: l_ty.clone(),
        op: param_op(0),
    });
    let p_piece = b.fresh();
    b.lets.push(Let {
        id: p_piece,
        ty: list_of(elem_ty.clone(), 4),
        op: param_op(1),
    });
    let p_flag = b.fresh();
    b.lets.push(Let {
        id: p_flag,
        ty: CoreType::Bool,
        op: param_op(2),
    });
    let p_groups = b.fresh();
    b.lets.push(Let {
        id: p_groups,
        ty: list_of(rec_ty, 4),
        op: param_op(3),
    });

    let mut cur = b.fresh();
    b.lets.push(Let {
        id: cur,
        ty: l_ty.clone(),
        op: Op::ListConcat {
            lhs: p_base,
            rhs: p_piece,
        },
    });
    let mut saved_mid = cur;
    let mid = chain_len >> 1;
    for step in 0..chain_len {
        let next = b.fresh();
        b.lets.push(Let {
            id: next,
            ty: l_ty.clone(),
            op: Op::ListConcat {
                lhs: cur,
                rhs: if mode == 1 && step == mid {
                    cur
                } else {
                    p_piece
                },
            },
        });
        if step == mid {
            saved_mid = cur;
        }
        cur = next;
    }

    let final_id = b.finish_mode(
        mode,
        &l_ty,
        elem_ty,
        (cur, saved_mid),
        (p_piece, p_flag, p_groups),
    );
    CoreProgram {
        params,
        tables: b.tables,
        body: Block {
            lets: b.lets,
            result: final_id,
        },
    }
}

#[test]
fn list_concat_liveness_preserves_values_across_chains_and_nested_blocks() {
    Hegel::new(|tc| {
        let chain_len = tc.draw(gs::integers::<usize>().min_value(2).max_value(24));
        let mode = tc.draw(gs::integers::<u8>().min_value(0).max_value(6));
        let cond_val = tc.draw(gs::booleans());
        let seed_item = tc.draw(gs::integers::<i64>().min_value(-50).max_value(50));

        let core = admit_core(build_concat_program(chain_len, mode), &env(1_000_000)).unwrap();
        let inputs = ValidatedInputs::new(
            &core,
            vec![
                Value::List(vec![Value::Int(seed_item)]),
                Value::List(vec![Value::Int(seed_item.saturating_add(1))]),
                Value::Bool(cond_val),
                Value::List(vec![
                    Value::Record(BTreeMap::from([("g".into(), Value::Int(1))])),
                    Value::Record(BTreeMap::from([("g".into(), Value::Int(1))])),
                ]),
            ],
            BTreeMap::new(),
        )
        .unwrap();
        let report = eval(&core, &inputs).unwrap();
        let reference = eval_reference(&core, &inputs, u64::MAX).unwrap();
        assert_eq!(report, reference);
        if mode == 0 {
            let mut expected_items = vec![Value::Int(seed_item)];
            for _ in 0..=chain_len {
                expected_items.push(Value::Int(seed_item.saturating_add(1)));
            }
            assert_eq!(report.exit, EvalExit::Value(Value::List(expected_items)));
        }
    })
    .settings(
        Settings::new()
            .test_cases(120)
            .derandomize(true)
            .database(None),
    )
    .run();
}

struct ListShape {
    row_ty: CoreType,
    key_ty: CoreType,
    fields: Vec<String>,
    rows: Vec<Value>,
    probes: Vec<Value>,
    select: Vec<String>,
}

fn build_list_shape(shape: u8, raw_rows: &[(i64, i64)], raw_probes: &[i64]) -> ListShape {
    let k_int = int(0, 20);
    let v_int = int(-100, 100);
    let text_ty = CoreType::Text { max_bytes: 32 };
    match shape {
        0 => ListShape {
            row_ty: k_int.clone(),
            key_ty: k_int,
            fields: Vec::new(),
            rows: raw_rows.iter().map(|&(k, _)| Value::Int(k)).collect(),
            probes: raw_probes.iter().map(|&k| Value::Int(k)).collect(),
            select: Vec::new(),
        },
        1 => ListShape {
            row_ty: text_ty.clone(),
            key_ty: text_ty,
            fields: Vec::new(),
            rows: raw_rows
                .iter()
                .map(|&(k, _)| Value::Text(format!("k{k}")))
                .collect(),
            probes: raw_probes
                .iter()
                .map(|&k| Value::Text(format!("k{k}")))
                .collect(),
            select: Vec::new(),
        },
        2 => ListShape {
            row_ty: CoreType::Bool,
            key_ty: CoreType::Bool,
            fields: Vec::new(),
            rows: raw_rows
                .iter()
                .map(|&(k, _)| Value::Bool(k.rem_euclid(2) == 0))
                .collect(),
            probes: raw_probes
                .iter()
                .map(|&k| Value::Bool(k.rem_euclid(2) == 0))
                .collect(),
            select: Vec::new(),
        },
        3 => ListShape {
            row_ty: CoreType::Record {
                members: BTreeMap::from([("k".into(), k_int.clone()), ("v".into(), v_int)]),
            },
            key_ty: CoreType::Record {
                members: BTreeMap::from([("k".into(), k_int)]),
            },
            fields: vec!["k".into()],
            rows: raw_rows
                .iter()
                .map(|&(k, val)| {
                    Value::Record(BTreeMap::from([
                        ("k".into(), Value::Int(k)),
                        ("v".into(), Value::Int(val)),
                    ]))
                })
                .collect(),
            probes: raw_probes
                .iter()
                .map(|&k| Value::Record(BTreeMap::from([("k".into(), Value::Int(k))])))
                .collect(),
            select: vec!["v".into()],
        },
        4 => ListShape {
            row_ty: CoreType::Record {
                members: BTreeMap::from([("k".into(), text_ty.clone()), ("v".into(), v_int)]),
            },
            key_ty: CoreType::Record {
                members: BTreeMap::from([("k".into(), text_ty)]),
            },
            fields: vec!["k".into()],
            rows: raw_rows
                .iter()
                .map(|&(k, val)| {
                    Value::Record(BTreeMap::from([
                        ("k".into(), Value::Text(format!("t{k}"))),
                        ("v".into(), Value::Int(val)),
                    ]))
                })
                .collect(),
            probes: raw_probes
                .iter()
                .map(|&k| {
                    Value::Record(BTreeMap::from([("k".into(), Value::Text(format!("t{k}")))]))
                })
                .collect(),
            select: vec!["v".into()],
        },
        5 => ListShape {
            row_ty: CoreType::Record {
                members: BTreeMap::from([
                    ("a".into(), k_int.clone()),
                    ("b".into(), text_ty.clone()),
                    ("v".into(), v_int),
                ]),
            },
            key_ty: CoreType::Record {
                members: BTreeMap::from([("a".into(), k_int), ("b".into(), text_ty)]),
            },
            fields: vec!["a".into(), "b".into()],
            rows: raw_rows
                .iter()
                .map(|&(k, val)| {
                    Value::Record(BTreeMap::from([
                        ("a".into(), Value::Int(k.rem_euclid(5))),
                        ("b".into(), Value::Text(format!("b{}", k.div_euclid(5)))),
                        ("v".into(), Value::Int(val)),
                    ]))
                })
                .collect(),
            probes: raw_probes
                .iter()
                .map(|&k| {
                    Value::Record(BTreeMap::from([
                        ("a".into(), Value::Int(k.rem_euclid(5))),
                        ("b".into(), Value::Text(format!("b{}", k.div_euclid(5)))),
                    ]))
                })
                .collect(),
            select: vec!["v".into()],
        },
        _ => {
            let field_names: Vec<String> = (0..9).map(|i| format!("k{i}")).collect();
            let mut row_members: BTreeMap<String, CoreType> = field_names
                .iter()
                .map(|name| (name.clone(), k_int.clone()))
                .collect();
            row_members.insert("v".into(), v_int);
            let key_members: BTreeMap<String, CoreType> = field_names
                .iter()
                .map(|name| (name.clone(), k_int.clone()))
                .collect();
            let rows = raw_rows
                .iter()
                .map(|&(k, val)| {
                    let mut m: BTreeMap<String, Value> = field_names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            let off = i64::try_from(i).unwrap();
                            (
                                name.clone(),
                                Value::Int(k.saturating_add(off).rem_euclid(4)),
                            )
                        })
                        .collect();
                    m.insert("v".into(), Value::Int(val));
                    Value::Record(m)
                })
                .collect();
            let probes = raw_probes
                .iter()
                .map(|&k| {
                    let m: BTreeMap<String, Value> = field_names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            let off = i64::try_from(i).unwrap();
                            (
                                name.clone(),
                                Value::Int(k.saturating_add(off).rem_euclid(4)),
                            )
                        })
                        .collect();
                    Value::Record(m)
                })
                .collect();
            ListShape {
                row_ty: CoreType::Record {
                    members: row_members,
                },
                key_ty: CoreType::Record {
                    members: key_members,
                },
                fields: field_names,
                rows,
                probes,
                select: vec!["v".into()],
            }
        }
    }
}

fn oracle_key(val: &Value, fields: &[String]) -> Vec<String> {
    if fields.is_empty() {
        vec![format!("{val:?}")]
    } else if let Value::Record(m) = val {
        fields.iter().map(|f| format!("{:?}", m[f])).collect()
    } else {
        Vec::new()
    }
}

fn verify_lookup_and_distinct(
    params: IdxVec<ParamId, Param>,
    shape: ListShape,
    oracle: &BTreeMap<Vec<String>, Option<usize>>,
) {
    let v_int = int(-100, 100);
    let sel_ty = CoreType::Record {
        members: BTreeMap::from([("v".into(), v_int)]),
    };
    let lookup_prog = CoreProgram {
        params: params.clone(),
        tables: IdxVec::new(),
        body: Block {
            lets: vec![
                bind(0, list_of(shape.key_ty, 32), param_op(0)),
                bind(1, list_of(shape.row_ty.clone(), 64), param_op(1)),
                bind(
                    2,
                    list_of(opt(sel_ty.clone()), 64),
                    Op::List { items: Vec::new() },
                ),
                bind(
                    3,
                    list_of(opt(sel_ty.clone()), 64),
                    Op::Fold {
                        list: v(0),
                        init: v(2),
                        acc: v(4),
                        elem: v(5),
                        step: Block {
                            lets: vec![
                                bind(
                                    6,
                                    opt(sel_ty.clone()),
                                    Op::ListQuery {
                                        list: v(1),
                                        query: ListQuery::Lookup {
                                            key: v(5),
                                            select: shape.select,
                                        },
                                    },
                                ),
                                bind(
                                    7,
                                    list_of(opt(sel_ty.clone()), 1),
                                    Op::List { items: vec![v(6)] },
                                ),
                                bind(
                                    8,
                                    list_of(opt(sel_ty), 64),
                                    Op::ListConcat {
                                        lhs: v(4),
                                        rhs: v(7),
                                    },
                                ),
                            ],
                            result: v(8),
                        },
                    },
                ),
            ],
            result: v(3),
        },
    };
    let lookup_core = admit_core(lookup_prog, &env(1_000_000)).unwrap();
    let lookup_inputs = ValidatedInputs::new(
        &lookup_core,
        vec![
            Value::List(shape.probes.clone()),
            Value::List(shape.rows.clone()),
        ],
        BTreeMap::new(),
    )
    .unwrap();
    let expected_lookups: Vec<Value> = shape
        .probes
        .iter()
        .map(|p| match oracle.get(&oracle_key(p, &shape.fields)) {
            Some(Some(pos)) => {
                let Value::Record(m) = &shape.rows[*pos] else {
                    panic!("expected record");
                };
                Value::Some(Box::new(Value::Record(BTreeMap::from([(
                    "v".into(),
                    m["v"].clone(),
                )]))))
            }
            Some(None) | None => Value::None,
        })
        .collect();
    let lookup_rep = eval(&lookup_core, &lookup_inputs).unwrap();
    assert_eq!(
        lookup_rep,
        eval_reference(&lookup_core, &lookup_inputs, u64::MAX).unwrap()
    );
    assert_eq!(
        lookup_rep.exit,
        EvalExit::Value(Value::List(expected_lookups))
    );

    let distinct_prog = CoreProgram {
        params,
        tables: IdxVec::new(),
        body: Block {
            lets: vec![
                bind(0, list_of(shape.row_ty, 64), param_op(1)),
                bind(
                    1,
                    int(0, 64),
                    Op::ListQuery {
                        list: v(0),
                        query: ListQuery::DistinctCount {
                            fields: shape.fields,
                        },
                    },
                ),
            ],
            result: v(1),
        },
    };
    let distinct_core = admit_core(distinct_prog, &env(1_000_000)).unwrap();
    let distinct_inputs = ValidatedInputs::new(
        &distinct_core,
        vec![Value::List(shape.probes), Value::List(shape.rows)],
        BTreeMap::new(),
    )
    .unwrap();
    let distinct_rep = eval(&distinct_core, &distinct_inputs).unwrap();
    assert_eq!(
        distinct_rep,
        eval_reference(&distinct_core, &distinct_inputs, u64::MAX).unwrap()
    );
    assert_eq!(
        distinct_rep.exit,
        EvalExit::Value(Value::Int(i64::try_from(oracle.len()).unwrap()))
    );
}

#[test]
fn list_index_queries_match_oracle_across_key_shapes_and_duplicates() {
    Hegel::new(|tc| {
        let shape_id = tc.draw(gs::integers::<u8>().min_value(0).max_value(6));
        let row_count = tc.draw(gs::integers::<usize>().min_value(0).max_value(32));
        let mut raw_rows = Vec::with_capacity(row_count);
        for _ in 0..row_count {
            let k = tc.draw(gs::integers::<i64>().min_value(0).max_value(12));
            let val = tc.draw(gs::integers::<i64>().min_value(-100).max_value(100));
            raw_rows.push((k, val));
        }
        let raw_probes: Vec<i64> = tc.draw(
            gs::vecs(gs::integers::<i64>().min_value(0).max_value(15))
                .min_size(1)
                .max_size(16),
        );

        let shape = build_list_shape(shape_id, &raw_rows, &raw_probes);
        let mut oracle: BTreeMap<Vec<String>, Option<usize>> = BTreeMap::new();
        for (pos, r) in shape.rows.iter().enumerate() {
            oracle
                .entry(oracle_key(r, &shape.fields))
                .and_modify(|slot| *slot = None)
                .or_insert(Some(pos));
        }

        let mut params = IdxVec::new();
        params
            .push(Param {
                name: "probes".into(),
                ty: list_of(shape.key_ty.clone(), 32),
            })
            .unwrap();
        params
            .push(Param {
                name: "rows".into(),
                ty: list_of(shape.row_ty.clone(), 64),
            })
            .unwrap();

        let has_prog = CoreProgram {
            params: params.clone(),
            tables: IdxVec::new(),
            body: Block {
                lets: vec![
                    bind(0, list_of(shape.key_ty.clone(), 32), param_op(0)),
                    bind(1, list_of(shape.row_ty.clone(), 64), param_op(1)),
                    bind(
                        2,
                        int(0, 100),
                        Op::Const {
                            value: Literal::Int(0),
                        },
                    ),
                    bind(
                        3,
                        int(0, 100),
                        Op::Fold {
                            list: v(0),
                            init: v(2),
                            acc: v(4),
                            elem: v(5),
                            step: Block {
                                lets: vec![
                                    bind(
                                        6,
                                        CoreType::Bool,
                                        Op::ListQuery {
                                            list: v(1),
                                            query: ListQuery::HasKey { key: v(5) },
                                        },
                                    ),
                                    bind(
                                        7,
                                        int(0, 1),
                                        ite(
                                            v(6),
                                            Block {
                                                lets: vec![bind(
                                                    8,
                                                    int(1, 1),
                                                    Op::Const {
                                                        value: Literal::Int(1),
                                                    },
                                                )],
                                                result: v(8),
                                            },
                                            Block {
                                                lets: vec![bind(
                                                    9,
                                                    int(0, 0),
                                                    Op::Const {
                                                        value: Literal::Int(0),
                                                    },
                                                )],
                                                result: v(9),
                                            },
                                        ),
                                    ),
                                    bind(10, int(0, 100), bin(BinOp::Add, v(4), v(7))),
                                ],
                                result: v(10),
                            },
                        },
                    ),
                ],
                result: v(3),
            },
        };

        let has_core = admit_core(has_prog, &env(1_000_000)).unwrap();
        let has_inputs = ValidatedInputs::new(
            &has_core,
            vec![
                Value::List(shape.probes.clone()),
                Value::List(shape.rows.clone()),
            ],
            BTreeMap::new(),
        )
        .unwrap();
        let expected_hits = i64::try_from(
            shape
                .probes
                .iter()
                .filter(|p| oracle.contains_key(&oracle_key(p, &shape.fields)))
                .count(),
        )
        .unwrap();
        let has_rep = eval(&has_core, &has_inputs).unwrap();
        assert_eq!(
            has_rep,
            eval_reference(&has_core, &has_inputs, u64::MAX).unwrap()
        );
        assert_eq!(has_rep.exit, EvalExit::Value(Value::Int(expected_hits)));

        if !shape.select.is_empty() {
            verify_lookup_and_distinct(params, shape, &oracle);
        }
    })
    .settings(
        Settings::new()
            .test_cases(120)
            .derandomize(true)
            .database(None),
    )
    .run();
}
