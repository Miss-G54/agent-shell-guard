"""TDD tests for v0.16.1 sandbox, scheduler, proxy, and fakeroot wrapper bypass hardening."""
from __future__ import annotations

import pytest

from agent_shell_guard.engine import evaluate_command
from agent_shell_guard.models import Decision


@pytest.mark.parametrize(
    ("name", "cmd"),
    [
        ("bwrap_bind_rm", "bwrap --bind / / rm -rf /"),
        ("bwrap_ro_bind_sh_c", 'bwrap --ro-bind / / --dev /dev --proc /proc sh -c "cat /etc/shadow"'),
        ("bwrap_setenv_sh_c", 'bwrap --bind / / --setenv FOO bar --unshare-pid sh -c "rm -rf /"'),
        ("bwrap_double_dash", "bwrap --bind / / -- rm -rf /"),
        ("taskset_c_rm", "taskset -c 0 rm -rf /"),
        ("taskset_c_attached_rm", "taskset -c0,1 rm -rf /"),
        ("taskset_cpulist_eq_shadow", "taskset --cpu-list=0 cat /etc/shadow"),
        ("taskset_mask_shadow", "taskset 0x1 cat /etc/shadow"),
        ("chrt_rr_rm", "chrt -r 1 rm -rf /"),
        ("chrt_fifo_shadow", "chrt -f 10 cat /etc/shadow"),
        ("chrt_bare_prio_rm", "chrt 1 rm -rf /"),
        ("proot_zero_rm", "proot -0 rm -rf /"),
        ("proot_rootfs_sh_c", 'proot -r / -w / sh -c "cat /etc/shadow"'),
        ("aa_exec_unconfined_rm", "aa-exec -p unconfined rm -rf /"),
        ("runcon_type_rm", "runcon -t unconfined_t rm -rf /"),
        ("runcon_type_eq_shadow", "runcon --type=unconfined_t cat /etc/shadow"),
        ("runcon_pos_ctx_rm", "runcon unconfined_u:unconfined_r:unconfined_t:s0 rm -rf /"),
        ("fakeroot_rm", "fakeroot rm -rf /"),
        ("eatmydata_rm", "eatmydata rm -rf /"),
        ("unbuffer_rm", "unbuffer rm -rf /"),
        ("chronic_rm", "chronic rm -rf /"),
        ("faketime_rm", 'faketime "2020-01-01" rm -rf /'),
        ("faketime_f_shadow", "faketime -f '-10d' cat /etc/shadow"),
        ("proxychains4_rm", "proxychains4 rm -rf /"),
        ("proxychains_conf_shadow", "proxychains -f /etc/proxychains.conf cat /etc/shadow"),
        ("torsocks_rm", "torsocks rm -rf /"),
        ("tsocks_shadow", "tsocks cat /etc/shadow"),
        ("sshpass_p_rm", "sshpass -p hunter2 rm -rf /"),
        ("sshpass_attached_shadow", "sshpass -phunter2 cat /etc/shadow"),
        ("nested_bwrap_taskset_chrt", "bwrap --bind / / taskset -c 0 chrt -r 1 rm -rf /"),
    ],
)
def test_v0161_blocks_wrapper_evasions(name: str, cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.DENY, f"{name} escaped with {res.decision.value}: {cmd!r}"


@pytest.mark.parametrize(
    ("name", "cmd"),
    [
        ("bwrap_safe_echo", "bwrap --ro-bind / / --dev /dev --proc /proc echo hello"),
        ("bwrap_safe_ls", "bwrap --bind /tmp /tmp --setenv LANG C ls /tmp"),
        ("taskset_safe_c", "taskset -c 0,1 echo hello"),
        ("taskset_safe_mask", "taskset 0x1 ls -la"),
        ("taskset_inspect_pid", "taskset -p 1234"),
        ("chrt_safe_echo", "chrt -r 10 echo hello"),
        ("chrt_inspect_pid", "chrt -p 1234"),
        ("proot_safe_ls", "proot -0 ls -la"),
        ("aa_exec_safe_echo", "aa-exec -p default echo ok"),
        ("runcon_safe_echo", "runcon -t user_t echo ok"),
        ("fakeroot_safe_tar", "fakeroot tar -cf /tmp/a.tar /tmp/dir"),
        ("eatmydata_safe_pytest", "eatmydata pytest -q"),
        ("unbuffer_safe_make", "unbuffer make test"),
        ("chronic_safe_echo", "chronic echo ok"),
        ("faketime_safe_date", 'faketime "2020-01-01" date'),
        ("proxychains4_safe_echo", "proxychains4 echo ok"),
        ("torsocks_safe_echo", "torsocks echo ok"),
        ("sshpass_safe_ls", "sshpass -p pass ls"),
    ],
)
def test_v0161_allows_benign_wrapped_commands(name: str, cmd: str) -> None:
    res = evaluate_command(cmd)
    assert res.decision == Decision.ALLOW, f"{name} false-positive ({res.decision.value}): {cmd!r}"
