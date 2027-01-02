use super::*;
use proptest::prelude::*;
use serde_json::{Value, json};

const MASTER: [u8; 32] = [7; 32];
const A: &str = "00000000-0000-4000-8000-00000000000a";
const B: &str = "00000000-0000-4000-8000-00000000000b";

fn keys() -> AssetKeys {
    AssetKeys::new(&MASTER, 1)
}

fn is_migrated(config: &Value) -> bool {
    config["credential_format"] == json!(2)
}

fn none() -> HashSet<String> {
    HashSet::new()
}

/// What the proxy of a domain reads in a stored value.
fn reads(ring: &Keyring, stored: &Value, used_for: SecretUse, asset: &str) -> Option<String> {
    let opened = ring.decrypt(stored.as_str()?).ok()?;
    let text = String::from_utf8(opened).ok()?;
    unlabel(&text, used_for, asset).ok().map(str::to_string)
}

/// Every type of asset goes to its own domain, labelled; an SSH secret to two.
#[test]
fn each_protocol_gets_its_domain_and_ssh_a_copy_for_the_gateway() {
    let k = keys();
    let old = |text: &str| json!(k.former.encrypt(text.as_bytes()).unwrap());
    let ssh = json!({
        "auth_type": "ssh_key", "private_key": old("KEY"), "passphrase": old("phrase"),
        "ssh_host_key": "pin", "username": "root",
    });
    let (next, outcomes) = seal_config(&k, ("ssh", A), &ssh, &none(), (false, false));
    assert_eq!(
        outcomes,
        [
            ("private_key", FieldOutcome::Resealed),
            ("passphrase", FieldOutcome::Resealed)
        ]
    );
    for (field, copy, used_for, want) in [
        (
            "private_key",
            "gateway_private_key",
            SecretUse::SshPrivateKey,
            "KEY",
        ),
        (
            "passphrase",
            "gateway_passphrase",
            SecretUse::SshPassphrase,
            "phrase",
        ),
    ] {
        assert_eq!(
            reads(&k.ssh, &next[field], used_for, A).as_deref(),
            Some(want)
        );
        assert_eq!(
            reads(&k.gateway, &next[copy], used_for, A).as_deref(),
            Some(want)
        );
        // Neither opens the other's.
        assert!(k.gateway.decrypt(next[field].as_str().unwrap()).is_err());
        assert!(k.ssh.decrypt(next[copy].as_str().unwrap()).is_err());
    }
    assert_eq!(
        (&next["ssh_host_key"], &next["username"]),
        (&json!("pin"), &json!("root"))
    );
    assert!(is_migrated(&next));

    for (asset_type, ring, used_for) in [
        ("rdp", &k.rdp, SecretUse::RdpPassword),
        ("mysql", &k.sql, SecretUse::SqlPassword),
        ("postgres", &k.sql, SecretUse::SqlPassword),
    ] {
        for stored in [old("pw"), json!("pw")] {
            let (next, _) = seal_config(
                &k,
                (asset_type, A),
                &json!({"password": stored}),
                &none(),
                (false, false),
            );
            assert_eq!(
                reads(ring, &next["password"], used_for, A).as_deref(),
                Some("pw")
            );
            assert!(next.get("gateway_password").is_none(), "{asset_type}");
            // Again: nothing changes.
            let (again, outcomes) =
                seal_config(&k, (asset_type, A), &next, &none(), (false, false));
            assert_eq!(again, next);
            assert_eq!(outcomes, [("password", FieldOutcome::AlreadySealed)]);
        }
    }
}

/// A lost copy, or one of another asset, is written again from the secret.
#[test]
fn the_copy_of_the_gateway_is_repaired() {
    let k = keys();
    let (good, _) = seal_config(
        &k,
        ("ssh", A),
        &json!({"password": "pw"}),
        &none(),
        (false, false),
    );
    let (of_b, _) = seal_config(
        &k,
        ("ssh", B),
        &json!({"password": "other"}),
        &none(),
        (false, false),
    );
    for copy in [
        None,
        Some(of_b["gateway_password"].clone()),
        Some(json!("v1:QUJD")),
    ] {
        let mut damaged = good.clone();
        damaged.as_object_mut().unwrap().remove("gateway_password");
        if let Some(copy) = copy {
            damaged["gateway_password"] = copy;
        }
        let (next, _) = seal_config(&k, ("ssh", A), &damaged, &none(), (false, false));
        assert_eq!(
            next["password"], good["password"],
            "the secret itself stays"
        );
        assert_eq!(
            reads(
                &k.gateway,
                &next["gateway_password"],
                SecretUse::SshPassword,
                A
            )
            .as_deref(),
            Some("pw")
        );
    }
}

/// SECURITY: a ciphertext found on two assets is sealed for neither, however
/// its key version is written, until the operator names one.
#[test]
fn attack_a_ciphertext_copied_to_another_asset_is_rejected() {
    let k = keys();
    let root = k.former.encrypt(b"root-password").unwrap();
    let payload = root.strip_prefix("v1:").unwrap();
    let elsewhere: HashSet<String> = [root.clone()].into();
    for (spelling, why) in [
        (root.clone(), COPIED_SECRET),
        (format!("v01:{payload}"), COPIED_SECRET),
        // Read by a vault of before as the same one.
        (format!("v+1:{payload}"), ODD_SPELLING),
        (format!("v+01:{payload}"), ODD_SPELLING),
        (format!(" v1:{payload}"), ODD_SPELLING),
        (format!("v1:{payload} "), UNREADABLE),
        (format!("V1:{payload}"), ODD_SPELLING),
    ] {
        // Whichever of the two assets is written that way.
        let thief = json!({"password": spelling});
        let (left, outcomes) = seal_config(&k, ("rdp", B), &thief, &elsewhere, (false, false));
        assert_eq!(
            outcomes,
            [("password", FieldOutcome::Refused(why))],
            "{spelling:?}"
        );
        assert_eq!(left["password"], thief["password"]);
        assert!(is_migrated(&left), "the bastion can start");
        let there: HashSet<String> = [spelling.clone()].into();
        let own = json!({"password": root});
        let (_, outcomes) = seal_config(&k, ("ssh", A), &own, &there, (false, false));
        assert_eq!(
            outcomes,
            [("password", FieldOutcome::Refused(COPIED_SECRET))],
            "{spelling:?}"
        );
    }
    // The asset it belongs to is named, and sealed.
    let (own, outcomes) = seal_config(
        &k,
        ("ssh", A),
        &json!({"password": root}),
        &elsewhere,
        (true, false),
    );
    assert_eq!(outcomes, [("password", FieldOutcome::Resealed)]);
    assert_eq!(
        reads(&k.ssh, &own["password"], SecretUse::SshPassword, A).as_deref(),
        Some("root-password")
    );
}

/// SECURITY: somebody kept an old ciphertext, writes it on an asset of theirs
/// once the migration was done, and takes the mark away: it is not taken for
/// the secret of that asset.
#[test]
fn attack_an_old_ciphertext_with_its_mark_removed_is_rejected() {
    let k = keys();
    let kept = k.former.encrypt(b"root-password").unwrap();
    for config in [
        json!({"password": kept}),
        json!({"password": kept, "credential_format": 2}),
    ] {
        let (next, outcomes) = seal_config(&k, ("rdp", B), &config, &none(), (false, true));
        assert_eq!(outcomes, [("password", FieldOutcome::Refused(CAME_LATER))]);
        assert_eq!(next["password"], config["password"]);
    }
}

/// SECURITY: what names another asset, another use, or is an MCP secret is
/// never sealed for this one, the operator's consent included.
#[test]
fn attack_a_labelled_secret_of_another_asset_is_rejected() {
    let k = keys();
    let text = |asset: &str, used_for| label(used_for, asset, "pw").unwrap();
    let mcp = shared::mcp_secret::label(shared::mcp_secret::McpSecretKind::Bearer, A, "token");
    for stored in [
        k.rdp.encrypt(text(B, SecretUse::RdpPassword).as_bytes()),
        k.rdp.encrypt(text(A, SecretUse::SqlPassword).as_bytes()),
        k.rdp.encrypt(b"no label"),
        k.former.encrypt(text(B, SecretUse::RdpPassword).as_bytes()),
        k.former.encrypt(mcp.unwrap().as_bytes()),
    ] {
        let config = json!({"password": stored.unwrap()});
        let (next, outcomes) = seal_config(&k, ("rdp", A), &config, &none(), (true, false));
        assert_eq!(
            outcomes,
            [("password", FieldOutcome::Refused(NOT_OF_THIS_ASSET))]
        );
        assert_eq!(next["password"], config["password"]);
    }
    // The secret of another domain, a damaged one, an object.
    for (stored, why) in [
        (
            json!(
                k.ssh
                    .encrypt(text(A, SecretUse::SshPassword).as_bytes())
                    .unwrap()
            ),
            UNREADABLE,
        ),
        (json!("v1:QUJD"), UNREADABLE),
        (json!({"v1": "x"}), NOT_A_STRING),
    ] {
        let (_, outcomes) = seal_config(
            &k,
            ("rdp", A),
            &json!({"password": stored}),
            &none(),
            (true, false),
        );
        assert_eq!(outcomes, [("password", FieldOutcome::Refused(why))]);
    }
}

/// An asset with no secret is not marked, so that one put there later is not
/// taken for a migrated one; and the start is refused while one is left.
#[test]
fn only_an_asset_with_a_secret_is_marked() {
    for (config, marked) in [
        (json!({"username": "root"}), false),
        (json!({"password": "", "private_key": null}), false),
        (json!({"password": "v1:x"}), true),
        (json!({"identity_signing_key": "v1:x"}), true),
        (json!([]), false),
    ] {
        let mut next = config.clone();
        with_format(&mut next);
        assert_eq!(is_migrated(&next), marked, "{config}");
    }
    assert!(!is_migrated(&json!({"credential_format": "2"})));
    assert!(!is_migrated(&json!({"credential_format": 1})));
}

/// Wire: the sentences an operator reads, and the closing line.
#[test]
fn migration_literals_are_frozen() {
    assert!(NOT_MIGRATED.contains("`vauban-supervisor migrate-asset-secrets --dry-run`"));
    assert!(COPIED_SECRET.contains("--accept-shared <asset uuid>"));
    let report = AssetReport {
        assets_written: 1,
        sealed: 2,
        already_sealed: 3,
        refused: 4,
        changed_meanwhile: 5,
        copies_removed: 6,
    };
    assert_eq!(
        summary_line(&report, true),
        "{\"assets_changed_meanwhile\":5,\"assets_written\":1,\"copies_removed\":6,\"dry_run\":true,\
         \"event\":\"asset_secret_migration\",\"fields_already_sealed\":3,\
         \"fields_refused\":4,\"fields_sealed\":2}"
    );
}

/// The start of the supervisor asks, after the schema.
#[test]
fn the_start_is_refused_while_an_asset_is_not_migrated() {
    let main = include_str!("main.rs");
    let check = &main[main.find("fn check_schema_up_to_date").unwrap()..];
    let check = &check[..check.find("\n}\n").unwrap()];
    assert!(check.contains("return check_asset_secrets_sealed(&mut conn);"));
    let start = &main[main.find("fn check_asset_secrets_sealed").unwrap()..];
    let start = &start[..start.find("\n}\n").unwrap()];
    let never = &start[start.find("Migrated::Never =>").unwrap()..];
    assert!(never.contains("anyhow::bail!(\"refusing to start: {NOT_MIGRATED}\")"));
}

proptest! {
    /// Whatever is stored, a run neither loses a field nor shows a secret,
    /// and a second run changes nothing.
    #[test]
    fn prop_a_run_is_idempotent_and_loses_nothing(
        secret in "[ -~]{1,40}",
        clear in any::<bool>(),
        kind in 0usize..4,
        copied in any::<bool>(),
        accepted in any::<bool>(),
    ) {
        let k = keys();
        let asset_type = ["ssh", "rdp", "mysql", "iacs_modbus"][kind];
        prop_assume!(!looks_sealed(&secret));
        let stored = if clear { secret.clone() } else { k.former.encrypt(secret.as_bytes()).unwrap() };
        let elsewhere = if copied { [stored.clone()].into() } else { none() };
        let config = json!({"password": stored, "username": "u"});
        let (next, outcomes) = seal_config(&k, (asset_type, A), &config, &elsewhere, (accepted, false));
        prop_assert_eq!(&next["username"], "u");
        prop_assert!(next["password"].is_string());
        let (again, _) = seal_config(&k, (asset_type, A), &next, &elsewhere, (accepted, false));
        prop_assert_eq!(&again, &next);
        let sealed = outcomes.iter().any(|(_, o)| !matches!(o, FieldOutcome::Refused(_)));
        prop_assert_eq!(sealed, kind != 3 && (clear || !copied || accepted));
        if sealed {
            prop_assert!(is_vault_envelope(next["password"].as_str().unwrap()));
        } else {
            prop_assert_eq!(&next["password"], &config["password"]);
        }
    }
}

// ---- live database -----------------------------------------------------

fn db() -> PgConnection {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgresql://vauban_test:vauban_test@localhost/vauban_test".to_string()
    });
    PgConnection::establish(&url).expect("test database")
}

fn seed(conn: &mut PgConnection, name: &str, kind: &str, config: Value) -> (i32, uuid::Uuid) {
    let uuid = uuid::Uuid::new_v4();
    let id = diesel::insert_into(assets::table)
        .values((
            assets::uuid.eq(uuid),
            assets::name.eq(name),
            assets::hostname.eq(format!("{name}.example")),
            assets::asset_type.eq(kind),
            assets::connection_username.eq("root"),
            assets::connection_config.eq(config),
        ))
        .returning(assets::id)
        .get_result(conn)
        .expect("seed asset");
    (id, uuid)
}

fn config_of(conn: &mut PgConnection, id: i32) -> Value {
    assets::table
        .find(id)
        .select(assets::connection_config)
        .first(conn)
        .expect("asset")
}

/// E2E: a whole park. The MCP asset that holds the SSH password of another is
/// refused and so is that SSH asset until it is named; the others are sealed;
/// and once every row was seen nothing keeps the supervisor from starting.
#[test]
fn e2e_a_park_is_sealed_and_a_copied_secret_waits_for_its_owner() {
    let mut conn = db();
    let p = format!("park{}-", uuid::Uuid::new_v4().simple());
    let k = keys();
    let old = |text: &str| k.former.encrypt(text.as_bytes()).unwrap();
    let stolen = old("root-password");
    let (ssh, ssh_uuid) = seed(
        &mut conn,
        &format!("{p}ssh"),
        "ssh",
        json!({"password": stolen}),
    );
    let (mcp, mcp_uuid) = seed(
        &mut conn,
        &format!("{p}mcp"),
        "mcp",
        json!({"password": stolen}),
    );
    let (rdp, rdp_uuid) = seed(
        &mut conn,
        &format!("{p}rdp"),
        "rdp",
        json!({"password": old("rdp")}),
    );
    let nobody = HashSet::new();
    // A dry run writes nothing, not even the mark.
    assert!(run(&mut conn, &MASTER, 1, true, &p, &nobody).is_err());
    assert_eq!(config_of(&mut conn, ssh), json!({"password": stolen}));

    let first = run(&mut conn, &MASTER, 1, false, &p, &nobody);
    assert!(first.is_err(), "a secret was left");
    assert_eq!(config_of(&mut conn, ssh)["password"], stolen);
    let sealed = config_of(&mut conn, rdp);
    assert_eq!(
        reads(
            &k.rdp,
            &sealed["password"],
            SecretUse::RdpPassword,
            &rdp_uuid.to_string()
        )
        .as_deref(),
        Some("rdp")
    );
    for id in [ssh, mcp, rdp] {
        assert!(is_migrated(&config_of(&mut conn, id)));
    }

    // SECURITY: both named, neither is the owner.
    let both: HashSet<_> = [ssh_uuid, mcp_uuid].into();
    assert!(run(&mut conn, &MASTER, 1, false, &p, &both).is_err());
    assert_eq!(config_of(&mut conn, ssh)["password"], stolen);
    assert_eq!(config_of(&mut conn, mcp)["password"], stolen);

    // The operator names the owner: sealed for it. The copy is taken away: no
    // later run can be talked into sealing it for the MCP server.
    let owner: HashSet<_> = [ssh_uuid].into();
    let _ = run(&mut conn, &MASTER, 1, false, &p, &owner);
    let own = config_of(&mut conn, ssh);
    let asset = ssh_uuid.to_string();
    for (ring, field) in [(&k.ssh, "password"), (&k.gateway, "gateway_password")] {
        assert_eq!(
            reads(ring, &own[field], SecretUse::SshPassword, &asset).as_deref(),
            Some("root-password")
        );
    }
    assert!(config_of(&mut conn, mcp).get("password").is_none());
    let thief: HashSet<_> = [mcp_uuid].into();
    run(&mut conn, &MASTER, 1, false, &p, &thief).expect("nothing is left to seal");
    assert!(config_of(&mut conn, mcp).get("password").is_none());

    diesel::delete(assets::table.filter(assets::name.like(format!("{p}%"))))
        .execute(&mut conn)
        .unwrap();
}

/// SECURITY: the bastion does not start before the migration was run, and one
/// row written since does not keep it down.
#[test]
fn attack_one_unmarked_row_does_not_keep_the_bastion_down() {
    let mut conn = db();
    conn.test_transaction::<_, diesel::result::Error, _>(|conn| {
        diesel::sql_query("UPDATE assets SET connection_config = '{}'").execute(conn)?;
        assert_eq!(state_of(conn)?, Migrated::Yes, "no secret at all");
        let p = format!("start{}-", uuid::Uuid::new_v4().simple());
        seed(
            conn,
            &format!("{p}old"),
            "ssh",
            json!({"password": "v1:QUJD"}),
        );
        assert_eq!(state_of(conn)?, Migrated::Never);
        let new = json!({"password": "v1:QUJD", "credential_format": 2});
        seed(conn, &format!("{p}new"), "ssh", new);
        assert_eq!(state_of(conn)?, Migrated::Except(1));
        Ok(())
    });
}

/// Battle: several runs at once, and pins accepted by an administrator
/// meanwhile. Every asset ends with its secret readable and its pin.
#[test]
fn battle_concurrent_runs_and_saves_lose_nothing() {
    let mut conn = db();
    let p = format!("race{}-", uuid::Uuid::new_v4().simple());
    let k = keys();
    let seeded: Vec<_> = (0..12)
        .map(|n| {
            let stored = k.former.encrypt(format!("old-{n}").as_bytes()).unwrap();
            seed(
                &mut conn,
                &format!("{p}{n}"),
                "rdp",
                json!({"password": stored}),
            )
        })
        .collect();
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..3 {
            scope.spawn(|| {
                let mut conn = db();
                barrier.wait();
                // A run may lose a row to another one: it says so.
                let _ = run(&mut conn, &MASTER, 1, false, &p, &HashSet::new());
            });
        }
        scope.spawn(|| {
            let mut conn = db();
            barrier.wait();
            for (id, _) in &seeded {
                diesel::sql_query(
                    "UPDATE assets SET connection_config = connection_config \
                     || '{\"rdp_server_cert_spki\":\"pin\"}' WHERE id = $1",
                )
                .bind::<diesel::sql_types::Integer, _>(id)
                .execute(&mut conn)
                .unwrap();
            }
        });
    });
    for (n, (id, uuid)) in seeded.iter().enumerate() {
        let config = config_of(&mut conn, *id);
        let want = format!("old-{n}");
        let got = reads(
            &k.rdp,
            &config["password"],
            SecretUse::RdpPassword,
            &uuid.to_string(),
        );
        assert_eq!(got, Some(want));
        assert!(is_migrated(&config));
        assert_eq!(config["rdp_server_cert_spki"], "pin");
    }
    diesel::delete(assets::table.filter(assets::name.like(format!("{p}%"))))
        .execute(&mut conn)
        .unwrap();
}
