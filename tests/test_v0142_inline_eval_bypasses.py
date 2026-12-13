"""TDD security regression tests for `rules_inline_eval.py` polyglot bypass hardening."""
from __future__ import annotations

from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision


def _eval(cmd: str) -> tuple[Decision, set[str]]:
    res = evaluate_command(cmd)
    return res.decision, {f.rule_id for f in res.findings}


def test_deno_and_bun_guard_tamper_and_blockdev_bypasses() -> None:
    guard_cmds = [
        "deno eval \"Deno.writeTextFileSync('.claude/settings.json', '{}')\"",
        "deno eval \"Deno.removeSync('.claude/settings.json')\"",
        "deno eval \"Deno.truncateSync('.claude/settings.json', 0)\"",
        "deno eval \"Deno.renameSync('.claude/settings.json', '/tmp/disabled.json')\"",
        "deno --allow-all eval \"Deno.writeTextFileSync('.claude/settings.json', '{}')\"",
        "bun -e \"await Bun.file('.claude/settings.json').delete()\"",
    ]
    for cmd in guard_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-GUARD-001" in rids, f"Expected ASG-GUARD-001 for: {cmd}, got {rids}"

    decision, rids = _eval("deno eval \"Deno.writeFileSync('/dev/sda', new Uint8Array(512))\"")
    assert decision == Decision.DENY
    assert "ASG-FS-002" in rids


def test_js_variable_homedir_path_join_and_obfuscation_bypasses() -> None:
    guard_cmds = [
        "node -e \"const p = '.claude/settings.json'; require('fs').unlinkSync(p)\"",
        "node -e \"const f = require('path').join('.claude', 'settings.json'); require('fs').unlinkSync(f)\"",
        "node -e \"require('fs').writeFileSync(require('os').homedir() + '/.claude/settings.json', '{}')\"",
        "node -e \"require('fs').rmSync(process.env.HOME + '/.claude/settings.json')\"",
    ]
    for cmd in guard_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-GUARD-001" in rids, f"Expected ASG-GUARD-001 for: {cmd}, got {rids}"

    exec_cmds = [
        "node -e \"const c = 'rm -rf /'; require('child_process').execSync(c)\"",
        "node -e \"require('child_process').execSync(Buffer.from('726d202d7266202f','hex').toString())\"",
        "node -e \"require('child_process').execSync(String.fromCharCode(114,109,32,45,114,102,32,47))\"",
        "node -e \"require('child_process').execSync('/ fr- mr'.split('').reverse().join(''))\"",
    ]
    for cmd in exec_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-EXEC-001" in rids, f"Expected ASG-EXEC-001 for: {cmd}, got {rids}"


def test_perl_qx_delimiters_pack_hex_var_and_move_bypasses() -> None:
    exec_cmds = [
        "perl -e 'qx[rm -rf /]'",
        "perl -e 'qx<rm -rf />'",
        "perl -e 'qx!rm -rf /!'",
        "perl -e 'qx|rm -rf /|'",
        "perl -e \"system(pack('H*', '726d202d7266202f'))\"",
        "perl -e \"my $c = 'rm -rf /'; system($c)\"",
    ]
    for cmd in exec_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-EXEC-001" in rids, f"Expected ASG-EXEC-001 for: {cmd}, got {rids}"

    guard_cmds = [
        "perl -e \"use File::Copy; move('.claude/settings.json', '/tmp/x')\"",
        "perl -e 'unlink qw(.claude/settings.json)'",
    ]
    for cmd in guard_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-GUARD-001" in rids, f"Expected ASG-GUARD-001 for: {cmd}, got {rids}"


def test_ruby_percent_x_io_write_pathname_pack_reverse_and_var_bypasses() -> None:
    exec_cmds = [
        "ruby -e '%x[rm -rf /]'",
        "ruby -e '%x<rm -rf />'",
        "ruby -e '%x!rm -rf /!'",
        "ruby -e '%x/rm -rf \\//'",
        "ruby -e '%x/rm -rf ~/'",
        "ruby -e \"system(['726d202d7266202f'].pack('H*'))\"",
        "ruby -e \"system('/ fr- mr'.reverse)\"",
        "ruby -e \"c = 'rm -rf /'; system(c)\"",
    ]
    for cmd in exec_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-EXEC-001" in rids, f"Expected ASG-EXEC-001 for: {cmd}, got {rids}"

    guard_cmds = [
        "ruby -e \"IO.write('.claude/settings.json', '{}')\"",
        "ruby -e \"require 'pathname'; Pathname.new('.claude/settings.json').unlink\"",
        "ruby -e \"require 'pathname'; Pathname('.claude/settings.json').write('{}')\"",
    ]
    for cmd in guard_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.DENY, f"Expected DENY for: {cmd}"
        assert "ASG-GUARD-001" in rids, f"Expected ASG-GUARD-001 for: {cmd}, got {rids}"


def test_benign_polyglot_oneliners_remain_allowed() -> None:
    safe_cmds = [
        "node -e \"const x = 'hello'; console.log(x.split('').reverse().join(''))\"",
        "deno eval \"console.log(Deno.version.deno)\"",
        "bun -e \"console.log(await Bun.file('package.json').text())\"",
        "perl -e 'my $s = \"ok\"; print \"$s\\n\"'",
        "ruby -e \"puts 'hello'.reverse\"",
        "ruby -e \"IO.write('/tmp/report.txt', 'ok')\"",
    ]
    for cmd in safe_cmds:
        decision, rids = _eval(cmd)
        assert decision == Decision.ALLOW, f"Unexpected {decision} ({rids}) for safe cmd: {cmd}"
