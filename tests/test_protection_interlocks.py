"""Offline protection boundaries. Never send mail or call a Windows power action."""
import os
import time
from datetime import timedelta
from unittest.mock import patch
from test_sentinel import Base, sc, core, lk, wd, guard
import sentinel_shutdown as sd


class Interlocks(Base):
    def setUp(self):
        super().setUp()
        self.a = a = self.make_agent()
        a.config.update(shutdown_enabled=True, shutdown_strict=True, lock_enabled=True,
                        shutdown_grace_seconds=30, shutdown_after_failed_logons=4, max_arm_seconds=0)
        sc.write_json_atomic(sc.CONFIG_PATH, a.config)
        a.state.update(locked=True, config_hash=sc.config_hash(),
                       last_lock=dict(reason='session_lock', ok=True, at=self.ago(10)))
        a.save_state()
        self.lock = self.enterContext(patch.object(lk, 'do_lock', return_value={'locked':True}))
        self.power = self.enterContext(patch.object(lk, 'shutdown_workstation', return_value={'dry_run':True}))
        self.seat = self.enterContext(patch.object(sd, 'session_status', return_value='locked'))
        self.enterContext(patch.object(a, '_notify_custom_async'))
        self.enterContext(patch.object(core.notify, 'notify_custom'))
        self.enterContext(patch.object(a, '_shutdown_gate', return_value='locked'))

    @staticmethod
    def ago(seconds):
        return sc.iso(sc.now()-timedelta(seconds=seconds))

    def fail_at(self, rid, age):
        self.a.events.push('session',event='security',eid='4625',logon_type='7',
                           user=os.environ['USERNAME'],sid='S-1-test',at=self.ago(age),rid=str(rid))

    def due(self):
        a=self.a
        a._shutdown('failed_logons=4',delay=30)
        a._ticket['deadline']=a._pending_shutdown_at=time.time()-.1
        a.save_state()

    def test_late_prelock_and_valid_postlock(self):
        a=self.a
        for i in range(4):
            self.fail_at(i,20-i)
        a.brain_once()
        self.assertFalse(a._pending_shutdown_at)
        self.assertEqual(a._failed_logon_ts,[])
        for i in range(4):
            self.fail_at(10+i,6-i)
        a.brain_once()
        self.assertTrue(28 < a._pending_shutdown_at-time.time() <= 30)
        self.assertEqual(len(a._ticket['consumed']),4)

    def test_restored_old_counts_cannot_mix_with_this_lock(self):
        a=self.a
        a._failed_logon_ts=[time.time()-60]*3
        self.fail_at('new',2)
        a.brain_once()
        self.assertFalse(a._pending_shutdown_at)
        self.assertEqual(len(a._failed_logon_ts),1)

    def test_wts_dequeue_time_does_not_discard_valid_failures(self):
        a=self.a
        a.state['locked']=False
        a.events.push('session',event='lock',ts=self.ago(5))
        for i in range(4):
            self.fail_at(i,4-i)
        a.brain_once()
        self.assertGreater(a._pending_shutdown_at,time.time())

    def test_expiration_beats_due_shutdown(self):
        self.due()
        self.a.config['max_arm_seconds']=60
        self.a.brain_once()
        self.power.assert_not_called()
        self.assertFalse(sc.load_state()['armed'])
        self.assertFalse(sc.load_state().get('shutdown_commit'))

    def test_expire_during_final_mail_check(self):
        self.due()
        def expire(*args):
            self.a.state['expire_at']=self.ago(1)
            self.a.save_state()
            return {},0,'',''
        with patch.object(core.ack,'scan_mail',side_effect=expire):
            self.a._shutdown_tick()
        self.power.assert_not_called()
        self.assertFalse(self.a._pending_shutdown_at)

    def test_unlock_queued_beats_lock_retry_and_input(self):
        a=self.a
        a.state['locked']=False
        a._lock_check=time.monotonic()-.1
        self.seat.return_value='unlocked'
        a.events.push('session',event='lock')
        a.events.push('session',event='unlock')
        a._unlock_signal=True
        a.brain_once()
        self.lock.assert_not_called()
        self.assertFalse(sc.load_state()['armed'])

    def test_real_missed_lock_still_retries(self):
        a=self.a
        a.state['locked']=False
        a._lock_check=time.monotonic()-.1
        self.seat.return_value='unlocked'
        a.brain_once()
        self.lock.assert_called_once()

    def test_concurrent_alarm_joins_pending_lock(self):
        a=self.a
        a.state['locked']=False
        a.config['lock_on_alarm']=True
        with patch.object(a,'_notify_async'):
            first=a.open_incident('R1','S2','input')
            second=a.open_incident('R2','S2','device')
        self.lock.assert_called_once()
        a.events.push('session',event='lock')
        a.brain_once()
        for item in (first,second):
            self.assertTrue(item.get('mail_confirmed'))
            self.assertEqual(item['decision'],'pending')

    def watchdog(self, update):
        a=self.a
        a.state['locked']=False
        a.state.pop('last_lock',None)
        a.save_state()
        self.seat.return_value='unlocked'
        sc.write_json_atomic(wd.progress_path(),dict(session=a.session,misses=2,last_check=sc.iso()))
        def recover():
            sc.save_state(dict(a.state,**update))
        with patch.object(wd,'_stale_pids',return_value=[]),patch.object(wd,'_spawn_core',side_effect=recover):
            wd.run_once()

    def test_watchdog_rechecks_disarm(self):
        self.watchdog(dict(armed=False))
        self.lock.assert_not_called()
        self.assertFalse(sc.load_state()['armed'])

    def test_watchdog_rechecks_cycle(self):
        self.watchdog(dict(session='next'))
        self.lock.assert_not_called()
        self.assertEqual(sc.load_state()['session'],'next')

    def test_watchdog_rechecks_expiration(self):
        self.watchdog(dict(expire_at=self.ago(1)))
        self.lock.assert_not_called()

    def test_watchdog_keeps_legitimate_fallback(self):
        self.watchdog({})
        self.lock.assert_called_once()

    def test_unlock_after_commit_never_leaves_commit(self):
        self.due()
        a=self.a
        original=a.save_state
        def during_save():
            original()
            if a.state.get('shutdown_commit'):
                a._unlock_signal=True
        with patch.object(a,'save_state',side_effect=during_save):
            a._shutdown_tick()
        self.power.assert_not_called()
        self.assertFalse(sc.load_state().get('shutdown_commit'))
        self.assertFalse(a._shutdown_requested)
        self.assertFalse(a._ticket)
        self.assertFalse(a._pending_shutdown_at)
        self.assertEqual(sc.load_state()['shutdown_outcome']['status'],'cancelled')

    def test_expire_after_commit(self):
        self.due()
        a=self.a
        original=a.save_state
        def during_save():
            if a.state.get('shutdown_commit'):
                a.state['expire_at']=self.ago(1)
            original()
        with patch.object(a,'save_state',side_effect=during_save):
            a._shutdown_tick()
        self.power.assert_not_called()
        self.assertFalse(sc.load_state().get('shutdown_commit'))

    def test_final_wts_recheck_after_commit(self):
        self.due()
        self.seat.side_effect=lambda *args:'unlocked' if self.a.state.get('shutdown_commit') else 'locked'
        self.a._shutdown_tick()
        self.power.assert_not_called()
        self.assertFalse(sc.load_state().get('shutdown_commit'))

    def test_success_exactly_once(self):
        self.due()
        self.a._shutdown_tick()
        self.a._shutdown_tick()
        self.power.assert_called_once()
        self.assertTrue(sc.load_state().get('shutdown_commit'))

    def test_guard_login_after_commit_releases_ticket(self):
        st=dict(armed=True,session='S',owner_sid='sid',pending_at=time.time()-1)
        st['ticket']=core.auth.ticket('B','S',st['pending_at'])
        latest=({'armed':True,'session':'S'},{'shutdown_enabled':True,'shutdown_strict':True})
        with patch.object(guard.policy,'inputs',return_value=latest),patch.object(guard,'collector_ready',return_value=True), \
             patch.object(guard,'save_guard_state',return_value=True),patch.object(guard,'glog'), \
             patch.object(guard,'execute_shutdown') as system:
            guard.tick(st,{},False,logged_on_fn=lambda:bool(st.get('commit')))
            system.assert_not_called()
        self.assertFalse(st.get('commit'))
        self.assertFalse(st.get('ticket'))

    def test_queue_overflow_retains_unlock_and_cancels_retry(self):
        import queue
        a=self.a
        a.state['locked']=False
        a._lock_check=time.monotonic()-.1
        a.events.q=queue.Queue(maxsize=1)
        a.events.push('session',event='lock')
        with patch.object(core.user32,'DefWindowProcW',return_value=0), \
             patch.object(core.kernel32,'WTSGetActiveConsoleSessionId',return_value=42):
            a._wndproc(0,core.WM_WTSSESSION_CHANGE,core.WTS_SESSION_UNLOCK,42)
        a.brain_once()
        self.lock.assert_not_called()
        self.assertFalse(sc.load_state()['armed'])

    def test_native_retry_rechecks_permission(self):
        # Neither a real Windows call nor a live decision file is used.
        with patch.object(lk.ctypes.windll.user32,'LockWorkStation',return_value=False) as native, \
             patch.object(lk.time,'sleep'):
            from unittest.mock import Mock
            self.assertIsNone(lk.lock_workstation(Mock(side_effect=[True,False])))
            native.assert_called_once()
            native.reset_mock()
            native.side_effect=[False,True]
            self.assertTrue(lk.lock_workstation(lambda:True))
            self.assertEqual(native.call_count,2)

    def test_watchdog_does_not_lock_again_when_already_locked(self):
        self.seat.side_effect=lambda *args:'locked'
        self.watchdog({})
        self.lock.assert_not_called()
        core.notify.notify_custom.assert_called_once()

    def test_watchdog_cancel_during_preparation(self):
        def interrupted(*args,permitted=None):
            self.assertTrue(permitted())
            sc.save_state(dict(self.a.state,armed=False))
            self.assertFalse(permitted())
            return {'cancelled':True}
        self.lock.side_effect=interrupted
        self.watchdog({})
        self.lock.assert_called_once()
        self.assertFalse(sc.load_state()['armed'])

    def test_missing_lock_evidence_is_not_a_shutdown_trigger(self):
        self.a.state.pop('last_lock')
        for i in range(4):
            self.fail_at(i,4-i)
        self.a.brain_once()
        self.assertFalse(self.a._failed_logon_ts)
        self.assertFalse(self.a._pending_shutdown_at)

    def test_unlimited_remains_active_and_fixed_deadline_is_inclusive(self):
        st=dict(self.a.state,armed_at=self.ago(86400))
        self.assertTrue(sd.current(st,self.a.session,{'max_arm_seconds':0}))
        stamp=sc.now()
        st['expire_at']=sc.iso(stamp)
        self.assertFalse(sd.expired(st,{},stamp.timestamp()-.001))
        self.assertTrue(sd.expired(st,{},stamp.timestamp()))

    def test_post_commit_exception_cannot_leave_reservation(self):
        self.due()
        self.seat.side_effect=['locked','locked',OSError('WTS unavailable')]
        with self.assertRaises(OSError):
            self.a._shutdown_tick()
        self.power.assert_not_called()
        self.assertFalse(sc.load_state().get('shutdown_commit'))
        self.assertFalse(self.a._pending_shutdown_at)

    def test_new_session_during_commit_is_not_overwritten(self):
        self.due()
        a=self.a
        original=a.save_state
        def replace():
            original()
            if a.state.get('shutdown_commit'):
                sc.save_state(dict(armed=True,session='next',shutdown_commit='other'))
        with patch.object(a,'save_state',side_effect=replace):
            a._shutdown_tick()
        self.power.assert_not_called()
        self.assertEqual(sc.load_state(),dict(armed=True,session='next',shutdown_commit='other'))

    def test_prelogin_guard_expiry_during_write(self):
        st=dict(armed=True,session='S',owner_sid='sid',pending_at=time.time()-1)
        st['ticket']=core.auth.ticket('B','S',st['pending_at'])
        cfg=dict(shutdown_enabled=True,shutdown_strict=True)
        live=dict(armed=True,session='S')
        with patch.object(guard.policy,'inputs',side_effect=[(live,cfg),(dict(live,expire_at=self.ago(1)),cfg)]), \
             patch.object(guard,'collector_ready',return_value=True),patch.object(guard,'save_guard_state',return_value=True), \
             patch.object(guard,'glog'),patch.object(guard,'execute_shutdown') as system:
            guard.tick(st,{},False,logged_on_fn=lambda:False)
            system.assert_not_called()
        self.assertFalse(st.get('commit'))

    def test_isolated_prelogin_policy_requires_explicit_sync_and_active_cycle(self):
        import sys
        import sentinel_guard_policy as policy
        # Temporary synthetic profiles only. Never copy user credentials or change ACLs.
        from unittest.mock import Mock
        user=self.tmp/'user'
        private=self.tmp/'private'
        private.mkdir()
        user.mkdir()
        sid='S-1-test'
        config=user/'sentinel_config.json'
        sc.write_json_atomic(config,{'shutdown_grace_seconds':30})
        doc=dict(version=1, owner=dict(owner_sid=sid), pinned={config.name:policy.digest(config)},
                 config=dict(shutdown_enabled=True,shutdown_grace_seconds=30),code='eA==')
        state=dict(armed=True,session='cycle',armed_at=self.ago(30),owner_sid=sid)
        sc.write_json_atomic(user/'state.json',state)
        with patch.object(sys,'frozen',True,create=True),patch.object(sd,'identity',return_value={'owner_sid':'S-1-5-18'}), \
             patch.object(policy,'root',return_value=private),patch.object(policy,'profile',return_value=user), \
             patch.object(policy.mail,'_dpapi',return_value=b'fixture'),patch.object(sc,'SENTINEL_DIR',user), \
             patch.dict(os.environ,{'SENTINEL_DRY_RUN':''}):
            self.assertEqual(policy.inputs(),({},{}))
            sc.write_json_atomic(private/'policy.json',doc)
            active,cfg=policy.inputs()
            self.assertTrue(active['armed'])
            self.assertEqual(cfg['shutdown_grace_seconds'],30)
            for changed in (dict(state,armed=False),dict(state,owner_sid='else'),dict(state,expire_at=self.ago(1))):
                sc.write_json_atomic(user/'state.json',changed)
                self.assertEqual(policy.inputs(),({},{}))
            sc.write_json_atomic(user/'state.json',state)
            sc.write_json_atomic(config,{'shutdown_grace_seconds':60})
            self.assertEqual(policy.inputs(),({},{}))

    def test_old_lock_never_acknowledges_new_request(self):
        a=self.a
        a.state['locked']=False
        a._lock(None,'lock_retry')
        a.events.push('session',event='lock',ts=self.ago(60))
        a.brain_once()
        self.assertFalse(a.state['locked'])
        self.assertTrue(a._lock_check)
        a.events.push('session',event='lock')
        a.brain_once()
        self.assertTrue(a.state['locked'])
        self.assertFalse(a._lock_check)

    def test_queued_unlock_beats_fallback_probe(self):
        a=self.a
        a._unlock_probe_count=1
        a.state['last_lock']['at']=self.ago(40)
        a.events.push('session',event='unlock')
        with patch.object(a,'_workstation_locked',return_value=False):
            a.brain_once()
        self.assertEqual(sc.load_state()['disarm_reason'],'owner_unlocked')

    def test_missed_unlock_feed_beats_retry(self):
        a=self.a
        a.state['locked']=False
        a._lock_started=time.time()-4
        a._lock_check=time.monotonic()-.1
        self.seat.return_value='unlocked'
        a._accept_feed([dict(id='4801',ts=self.ago(1),sid='S-1-test',session_id=42)])
        a.brain_once()
        self.lock.assert_not_called()
        self.assertFalse(sc.load_state()['armed'])
