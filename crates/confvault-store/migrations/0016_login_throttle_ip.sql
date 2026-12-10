-- Failed logins are also counted per client address.
CREATE INDEX audit_log_login_failures_ip_idx ON audit_log (ip, at) WHERE action = 'auth.login' AND NOT success;
