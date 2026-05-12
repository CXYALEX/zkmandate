use zkmandate_core::{
    Accumulator, Prover, Verifier, SlashingVerifier, ThresholdCommittee, Issuer, User
};
use ark_bls12_381::{Fr as Scalar, G1Projective as G1};
use ark_ff::UniformRand;
use ark_serialize::CanonicalSerialize;
use rand::thread_rng;
use std::time::Instant;

// 辅助函数：计算序列化大小 (Bytes)
fn get_size<T: CanonicalSerialize>(item: &T) -> usize {
    item.compressed_size()
}

// 辅助函数：运行 Benchmark 循环
fn bench_closure<F, R>(name: &str, iterations: u32, mut func: F) -> (f64, R)
where
    F: FnMut() -> R,
{
    let _ = func(); // Warm up

    let start = Instant::now();
    for _ in 0..iterations {
        let _ = func();
    }
    let total_duration = start.elapsed();
    
    let result = func(); // Last run for result

    let avg_ms = (total_duration.as_secs_f64() * 1000.0) / (iterations as f64);
    println!("{:<30} | Time: {:.4} ms", name, avg_ms);
    
    (avg_ms, result)
}

fn main() {
    let mut rng = thread_rng();
    let iterations = 100;

    println!("============================================================");
    println!(" Running Micro-benchmarks for Table 1 (BLS12-381)");
    println!(" Iterations per op: {}", iterations);
    println!("============================================================\n");

    // ---------------------------------------------------------
    // 0. Global Setup
    // ---------------------------------------------------------
    let num_attributes = 20; 
    println!("-> Testing with {} attributes", num_attributes);

    let issuer = Issuer::new(num_attributes); 
    let sk_u = Scalar::rand(&mut rng);

    // 动态生成属性
    let attr_vec: Vec<Scalar> = (0..num_attributes)
        .map(|i| Scalar::from(i as u64))
        .collect();

    let committee = ThresholdCommittee::new(3, 2);
    
    // 【修改点 1】初始化累加器
    let mut acc = Accumulator::new();
    
    // ---------------------------------------------------------
    // 1. Credential Issuance
    // ---------------------------------------------------------
    let (time_issue, (req, resp)) = bench_closure("Credential Issuance", iterations, || {
        let mut u = User::new(sk_u, attr_vec.clone());
        let req = u.prepare_issuance_request(&issuer.pk);
        let resp = issuer.issue_blind_credential(req.clone()).unwrap();
        (req, resp)
    });
    let size_issue = get_size(&resp);

    // ---------------------------------------------------------
    // 2. Credential Finalization
    // ---------------------------------------------------------
    let mut u_for_final = User::new(sk_u, attr_vec.clone());
    let req_final = u_for_final.prepare_issuance_request(&issuer.pk);
    let resp_final = issuer.issue_blind_credential(req_final).unwrap();

    let (time_finalize, _) = bench_closure("Credential Finalization", iterations, || {
        let mut u_clone = u_for_final.clone(); 
        let _success = u_clone.finalize_credential(resp_final.clone(), &issuer.pk);
    });

    // 准备一个已经 Finalized 的用户，用于后续步骤
    let mut valid_user = User::new(sk_u, attr_vec.clone());
    let valid_req = valid_user.prepare_issuance_request(&issuer.pk);
    let valid_resp = issuer.issue_blind_credential(valid_req).unwrap();
    valid_user.finalize_credential(valid_resp, &issuer.pk);
    
    // 【修改点 2】将用户加入累加器并生成 Witness
    // 必须确保用户已经在累加器中，且我们持有 Witness，否则 Prover 会 panic
    if let Some(c) = &valid_user.cred { 
        acc.add(c.e); // 将凭证中的 e 加入累加器
    }
    let acc_witness = acc.create_witness(valid_user.cred.as_ref().unwrap().e);

    // ---------------------------------------------------------
    // 3. Mandate Generation (Prover)
    // ---------------------------------------------------------
    let scope = b"benchmark_scope";
    let intent_hash = Scalar::from(999u64);
    let k_index = 1;

    let (time_mandate, (proof, _)) = bench_closure("Mandate Generation", iterations, || {
        // 【修改点 3】调用参数增加了 acc_witness, acc_pk, acc_val
        Prover::create_mandate(
            &valid_user,
            scope,
            intent_hash,
            k_index,
            committee.pk,
            &issuer.pk,
            acc_witness.clone(), // 传入 Witness (Option<G1>)
            acc.pk,              // 传入 Accumulator PK
            acc.current_val      // 传入 Accumulator 当前值
        )
    });
    let size_mandate = get_size(&proof);

    // ---------------------------------------------------------
    // 4. Access Verification (Verifier)
    // ---------------------------------------------------------
    let (time_verify, _) = bench_closure("Access Verification", iterations, || {
        // 【修改点 4】虽然参数列表长度没变，但逻辑变了，确保传入正确的 acc 参数
        Verifier::verify(
            &proof,
            scope,
            committee.pk,
            issuer.pk.h_vec.clone(),
            issuer.pk.h0,
            None, // Verifier 其实不需要明文 witness，这里传 None 即可 (lib中已改为 _acc_witness_ignored)
            acc.pk,          // 必须传入
            acc.current_val, // 必须传入
            issuer.pk.w
        )
    });

    // ---------------------------------------------------------
    // 5. CRLN Slashing
    // ---------------------------------------------------------
    let intent_a = Scalar::from(100u64);
    let intent_b = Scalar::from(200u64);
    
    // 【修改点 5】生成用于 Slashing 的证明时，也必须传入累加器参数
    let (proof_a, _) = Prover::create_mandate(
        &valid_user, scope, intent_a, 1, committee.pk, &issuer.pk, 
        acc_witness.clone(), acc.pk, acc.current_val
    );
    let (proof_b, _) = Prover::create_mandate(
        &valid_user, scope, intent_b, 1, committee.pk, &issuer.pk, 
        acc_witness.clone(), acc.pk, acc.current_val
    );

    let f_a = proof_a.f_tag;
    let c_a = proof_a.c_hash;
    let f_b = proof_b.f_tag;
    let c_b = proof_b.c_hash; 
    
    let (time_slash, recovered_pk) = bench_closure("CRLN Slashing", iterations * 10, || {
        SlashingVerifier::recover_identity(f_a, c_a, f_b, c_b).unwrap()
    });
    let size_slash = get_size(&recovered_pk);

    // ---------------------------------------------------------
    // 6. Audit Reconstruction
    // ---------------------------------------------------------
    let c1 = proof.c1;
    let c2 = proof.c2;

    let (time_audit, recovered_audit_pk) = bench_closure("Audit Reconstruction", iterations, || {
        let d1 = committee.decrypt_share(0, c1);
        let d2 = committee.decrypt_share(1, c1);
        committee.recover_identity(c2, vec![d1, d2], &[0, 1])
    });
    let size_audit = get_size(&recovered_audit_pk);

    // ---------------------------------------------------------
    // Print Table
    // ---------------------------------------------------------
    println!("\n\n=== LaTeX Table Data ===");
    println!("Paste this into your LaTeX table:\n");
    
    println!("\\textit{{Credential Issuance}} & {:.1} & {} \\\\", time_issue, size_issue);
    println!("\\textit{{Credential Finalization}} & {:.1} & -- \\\\", time_finalize);
    println!("\\textit{{Mandate Generation}} & {:.1} & {} \\\\", time_mandate, size_mandate);
    println!("\\textit{{Access Verification}} & {:.1} & -- \\\\", time_verify);
    println!("\\textit{{CRLN Slashing}} & {:.1} & {} \\\\", time_slash, size_slash);
    println!("\\textit{{Audit Reconstruction}} & {:.1} & {} \\\\", time_audit, size_audit);

    println!("\n============================================================");
}