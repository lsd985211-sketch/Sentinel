"""Isolated owner, installation and pre-login safety checks. No network or live actions."""
from datetime import timedelta
from unittest.mock import patch
from pathlib import Path
import tempfile
import sys
import time

import pytest
import sentinel_common as sc
import sentinel_guard_policy as policy
import sentinel_system_guard as guard
import sentinel_shutdown as sd


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory() as folder:
        yield Path(folder).resolve()


@pytest.fixture
def setup(tmp_path, monkeypatch):
    home,private = tmp_path/"home",tmp_path/"private"
    home.mkdir()
    for var in ("SENTINEL_DRY_RUN","SENTINEL_PROGRAMDATA","SENTINEL_HOME"):
        monkeypatch.delenv(var, raising=False)
    for name,value in (("SENTINEL_DIR",home),("CONFIG_PATH",home/"sentinel_config.json"),
                       ("STATE_PATH",home/"state.json")):
        monkeypatch.setattr(sc,name,value)
    monkeypatch.setattr(sys,"frozen",True,raising=False)
    monkeypatch.setattr(policy,"profile",lambda sid:home)
    monkeypatch.setattr(policy,"root",lambda:private)
    monkeypatch.setattr(policy,"_check_tasks",lambda:None)
    monkeypatch.setattr(policy.ctypes.windll.shell32,"IsUserAnAdmin",lambda:1)
    monkeypatch.setattr(policy.subprocess,"run",lambda *a,**kw:None)
    monkeypatch.setattr(sd,"identity",lambda:dict(owner_sid="sid",owner_user="owner"))
    sc.write_json_atomic(sc.CONFIG_PATH,dict(shutdown_enabled=True,shutdown_grace_seconds=30,
        max_arm_seconds=600,reply_code="581937"))
    return home,private


def armed():
    return dict(armed=True,session="cycle",owner_sid="sid",owner_user="owner",
                armed_at=sc.iso(sc.now()-timedelta(seconds=50)))


def activate(monkeypatch):
    sc.write_json_atomic(sc.STATE_PATH,armed())
    monkeypatch.setattr(sd,"identity",lambda:dict(owner_sid="S-1-5-18"))
    return policy.inputs()


def test_local_install_without_email(setup,monkeypatch):
    assert policy.install_command()==10
    assert not sc.STATE_PATH.exists()
    assert not (setup[1]/"sentinel_mail.json").exists()
    assert "code" not in sc.read_json(setup[1]/"policy.json")
    assert policy.inputs()==({},{})
    state,cfg=activate(monkeypatch)
    assert state["armed"] and cfg["_guard_local_only"] and not cfg["shutdown_enabled"]
    assert policy.readiness()=="local"
    sc.write_json_atomic(sc.STATE_PATH,dict(state,armed_at=sc.iso(sc.now()-timedelta(seconds=610))))
    assert policy.inputs()==({},{})


@pytest.mark.parametrize("change",["mail","secret","private","pin","local","owner","disarm"])
def test_remote_is_optional_and_pinned(setup,monkeypatch,change):
    home,private=setup
    mail=policy.mail
    sc.write_json_atomic(mail.config_path(),dict(account="sender@example.invalid",
        recipient="me@example.invalid",enabled=True))
    assert mail.set_secret("fixture-only")["ok"]
    assert policy.install_command()==0
    assert list(sc.read_json(private/"sentinel_mail.secret.json"))==["machine"]
    assert "reply_code" not in sc.read_json(private/"policy.json")["config"]
    state,cfg=activate(monkeypatch)
    assert policy.readiness()=="local_remote" and cfg["shutdown_enabled"]
    assert cfg["reply_code"]=="581937" and mail.has_secret()
    if change=="mail":
        sc.write_json_atomic(home/"sentinel_mail.json",{})
    elif change=="secret":
        (home/"sentinel_mail.secret.json").unlink()
    elif change=="private":
        sc.write_json_atomic(private/"sentinel_mail.json",{})
    elif change in ("local","pin"):
        values=sc.read_json(sc.CONFIG_PATH)
        values["shutdown_grace_seconds" if change=="local" else "reply_code"]=60 if change=="local" else "8901"
        sc.write_json_atomic(sc.CONFIG_PATH,values)
    else:
        sc.write_json_atomic(sc.STATE_PATH,dict(state,owner_sid="other") if change=="owner" else dict(state,armed=False))
    active,latest=policy.inputs()
    if change in ("local","owner","disarm"):
        assert not active and not latest
    else:
        assert active["armed"] and latest["_guard_local_only"]
        assert not latest["shutdown_enabled"] and not latest["remote_cancel"]
        assert not mail.has_secret()


@pytest.mark.parametrize("bad",["other","armed","pending","invalid","tasks","delay"])
def test_failed_install_preserves_policy(setup,monkeypatch,bad):
    assert policy.install_command()==10
    path=setup[1]/"policy.json"
    if bad=="other":
        sc.write_json_atomic(path,dict(owner=dict(owner_sid="another")))
    elif bad=="delay":
        sc.write_json_atomic(sc.CONFIG_PATH,dict(shutdown_grace_seconds=1))
    elif bad=="tasks":
        def fail():
            raise OSError("unavailable")
        monkeypatch.setattr(policy,"_check_tasks",fail)
    else:
        sc.write_json_atomic(sc.STATE_PATH,{"armed":armed(),"pending":{"shutdown_pending_at":42},
                                           "invalid":{"armed":"false"}}[bad])
    before=path.read_bytes()
    assert policy.install_command() not in (0,10) and path.read_bytes()==before


def events(count):
    return [dict(ts=sc.iso(sc.now()-timedelta(seconds=10-i)),id="4625",sid="sid",
                 user="owner",logon_type="2",rid=str(i)) for i in range(count)]


@pytest.mark.parametrize("case",["login","feed","other_session","late","invalid","unhealthy","disarmed",
                                 "missing_mail","normal","local","strict","read_error","stale"])
def test_guard_cycle(tmp_path,monkeypatch,case):
    monkeypatch.setenv("SENTINEL_DRY_RUN","1")
    monkeypatch.setattr(sc,"SENTINEL_DIR",tmp_path)
    state=armed()
    local=case in ("local","strict")
    cfg=dict(shutdown_enabled=case!="local",shutdown_after_failed_logons=4,shutdown_grace_seconds=30,
             shutdown_strict=case=="strict",remote_cancel=not local,reply_code="581937",_guard_local_only=local)
    start=time.time()
    st={"boot_marker":start-40}
    lines=events(4)
    sent=dict(status="sent",message_id="<guard@example.invalid>",accepted_at=start+(20 if case=="late" else 1))
    with patch.object(guard,"read_feed_lines",return_value=lines[:3]+[lines[1]]) as feed, \
         patch.object(guard,"execute_shutdown",return_value={"dry_run":True}) as action, \
         patch.object(guard,"send_alert",return_value={} if case=="missing_mail" else sent) as send, \
         patch.object(guard,"save_guard_state",return_value=True),patch.object(guard,"glog"), \
         patch.object(guard,"collector_ready",return_value=case!="unhealthy"), \
         patch.object(policy,"inputs",return_value=(state,cfg) if case!="invalid" else ({},{})), \
         patch.object(guard.auth,"targets",return_value={} if local else {"default":"route"}), \
         patch.object(guard.ack,"scan_mail",return_value=({},0,"","")) as scan, \
         patch.object(time,"time",return_value=start) as clock:
        guard.step(st,state,cfg,False)
        assert len(st["failed_ts"])==3 and not st["pending_at"]
        feed.return_value=lines
        guard.step(st,state,cfg,False)
        if case=="local":
            assert not st["pending_at"] and len(st["failed_ts"])==4
            send.assert_not_called()
            action.assert_not_called()
            return
        assert st["pending_at"]==start+30
        feed.return_value=[]
        clock.return_value=start+29
        guard.step(st,state,cfg,False,logged_on_fn=lambda:False)
        action.assert_not_called()
        if case=="feed":
            feed.return_value=[dict(ts=sc.iso(),id="4624",logon_type="2",sid="sid",rid="success")]
        if case=="read_error":
            feed.side_effect=OSError()
        if case=="disarmed":
            state["armed"]=False
        clock.return_value=start+(60 if case=="stale" else 30)
        guard.step(st,state,cfg,case=="login",logged_on_fn=lambda:case=="other_session")
        assert not st["pending_at"]
        guard.step(st,state,cfg,False,logged_on_fn=lambda:False)
        assert action.call_count==int(case in ("normal","strict"))
        if local:
            scan.assert_not_called()
            send.assert_not_called()


def test_unrelated_desktop_setting_does_not_disable_guard(setup,monkeypatch):
    mail=policy.mail
    values=sc.read_json(sc.CONFIG_PATH)
    policy.auth.store_pin(values,"583912")
    sc.write_json_atomic(sc.CONFIG_PATH,values)
    sc.write_json_atomic(mail.config_path(),dict(account="sender@example.invalid",
        recipient="me@example.invalid",enabled=True))
    assert mail.set_secret("fixture-only")["ok"]
    assert policy.install_command()==0
    sc.write_json_atomic(sc.CONFIG_PATH,dict(values,alarm_beep_enabled=True))
    state,cfg=activate(monkeypatch)
    assert state["armed"] and cfg["shutdown_enabled"] and cfg["reply_code"]=="583912"
    policy.auth.store_pin(values,"991122")
    sc.write_json_atomic(sc.CONFIG_PATH,values)
    assert policy.readiness()=="local"


def test_no_factory_remote_or_implicit_strict_mode(setup,monkeypatch):
    sc.write_json_atomic(sc.CONFIG_PATH,dict(shutdown_enabled=True))
    mail=policy.mail
    sc.write_json_atomic(mail.config_path(),dict(account="sender@example.invalid",
        recipient="me@example.invalid",enabled=True))
    assert mail.set_secret("fixture-only")["ok"]
    assert policy.install_command()==10
    state,cfg=activate(monkeypatch)
    assert state["armed"] and not cfg["shutdown_enabled"] and not cfg["shutdown_strict"]
