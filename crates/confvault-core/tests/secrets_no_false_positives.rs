use confvault_core::{Drivers, secrets};

#[test]
fn masking_leaves_password_settings_alone_and_hides_values() {
    let d = Drivers::builtin().unwrap();
    // (driver, line, must_change)
    let cases: &[(&str, &str, bool)] = &[
        ("cisco_nxos", "no password strength-check", false),
        ("cisco_ios", "password encryption aes", false),
        ("cisco_ios", "no service password-recovery", false),
        ("cisco_ios", " login authentication VTY", false),
        ("cisco_ios", " transport input ssh", false),
        ("cisco_ios", "aaa authentication enable default group TAC enable", false),
        ("cisco_ios", "crypto pki trustpoint TP-self-signed-1234", false),
        ("cisco_ios", " ppp chap hostname r1", false),
        ("aruba_aoss", "password minimum-length 8", false),
        ("aruba_aoss", "password configuration-control", false),
        ("aruba_aoss", "password aging 90", false),
        ("aruba_aoss", "password manager", false),
        ("aruba_aoscx", "password complexity", false),
        ("juniper_junos", "    authentication-order [ radius password ];", false),
        ("juniper_junos", "        password {", false),
        ("juniper_junos", "            minimum-length 10;", false),
        ("juniper_junos", "            encrypted-password \"$6$abc\"; ## SECRET-DATA", true),
        ("juniper_junos", "    plain-text-password;", false),
        ("fortinet_fortios", "    set auth-type password", false),
        ("fortinet_fortios", "    set authmethod psk", false),
        ("fortinet_fortios", "config system password-policy", false),
        ("fortinet_fortios", "    set admin-lockout-threshold 3", false),
        ("paloalto_panos", "      password-complexity {", false),
        ("paloalto_panos", "        enabled yes;", false),
        ("huawei_vrp", " authentication-mode aaa", false),
        ("huawei_vrp", " password-control login-attempt 3", false),
        ("arista_eos", "username admin privilege 15 role network-admin secret sha512 $6$xyz", true),
        ("arista_eos", "management api http-commands", false),
        ("mikrotik_routeros", "/user group add name=read policy=local,telnet,ssh,read,password", false),
        ("mikrotik_routeros", "/ip service set telnet disabled=yes", false),
        ("f5_tmos", "    password-memory 0", false),
        ("f5_tmos", "auth password-policy {", false),
        ("cisco_aireos", "config passwd-cleartext disable", false),
        ("cisco_ios", "banner motd ^C Authorised users only. Your password is personal. ^C", false),
        ("cisco_ios", "username bk privilege 15 password 0 Plain1", true),
        ("cisco_nxos", "username admin password 5 $5$abc role network-admin", true),
    ];
    let mut bad = vec![];
    for (n, line, must) in cases {
        let drv = d.get(n).unwrap();
        let out = secrets::mask(Some(&drv), line);
        let changed = out != *line;
        let warn = secrets::find_unmasked(&out);
        if changed != *must {
            bad.push(format!("{} {n}: {line:?} -> {out:?}", if *must { "MISSED" } else { "FALSE+" }));
        }
        if !*must && !warn.is_empty() {
            bad.push(format!("FALSE WARN {n}: {line:?} {warn:?}"));
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}
