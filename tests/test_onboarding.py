"""Check policy and delivery copy against actual feature states."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sentinel_onboarding as guide


class OnboardingPolicyTests(unittest.TestCase):
    def text(self, cfg):
        return '\n'.join(title + '\n' + body for title, body in guide.sections(4, cfg))

    def test_policy_matches_custom_values_and_independent_shutdown_switch(self):
        text = self.text({'grace_seconds': 47, 'lock_on_alarm': False, 'T2_seconds': 125,
                          'shutdown_enabled': True, 'shutdown_after_failed_logons': 7,
                          'shutdown_grace_seconds': 63, 'shutdown_failed_window_seconds': 333,
                          'capture_on_alarm': False})
        for value in ('47 秒', '125 秒', '333 秒', '7 次', '63 秒', '告警取证已关闭'):
            self.assertIn(value, text)
        no_lock = self.text({'lock_enabled': False, 'shutdown_enabled': True})
        self.assertIn('真实锁屏已关闭', no_lock)
        self.assertIn('关机兜底已开启', no_lock)
        self.assertNotIn('不会关机', no_lock)

    def test_immediate_lock_capture_and_dry_run_do_not_overpromise(self):
        text = self.text({'lock_on_alarm': True, 'capture_on_alarm': True, 'capture_webcam': True})
        self.assertIn('立即锁屏', text)
        self.assertIn('尝试摄像头抓拍', text)
        self.assertIn('可能没有照片', text)
        self.assertNotIn('12345678', self.text({'reply_code': '12345678'}))
        dry = self.text({'dry_run': True, 'lock_on_alarm': True})
        self.assertIn('不执行真实发信、锁屏或关机', dry)

    def test_checklist_distinguishes_saved_sent_partial_failed_and_dry_run(self):
        self.assertIn('尚不代表连通', guide.preparation_status({'ok': True}, True))
        self.assertIn('本次打开尚未测试', guide.preparation_status({'ok': True}, True))
        self.assertIn('亲自检查收件箱', guide.preparation_status({'ok': True}, True, 'sent'))
        self.assertIn('部分发送失败', guide.preparation_status({'ok': True}, True, 'partial'))
        self.assertIn('发送失败', guide.preparation_status({}, False, 'failed'))
        self.assertIn('未真实发送', guide.preparation_status({}, False, 'dry_run'))
        self.assertIn('部分邮箱配置未完成', guide.preparation_status({'ok': True, 'partial': True}, True))
        self.assertIn('本机口令键：已设置（不回显）',
                      guide.preparation_status({'ok': True}, True, ''))
        self.assertIn('本机口令键：未设置（将使用默认 Delete）',
                      guide.preparation_status({'ok': True}, True, '', False))

    def test_local_key_page_and_step_count(self):
        self.assertEqual(len(guide.STEP_TITLES), 6)
        self.assertEqual(guide.STEP_TITLES[2], '设置远程口令')
        self.assertEqual(guide.STEP_TITLES[3], '设置本机口令键')
        text = '\n'.join(title + '\n' + body for title, body in
                         guide.sections(3, {'local_disarm_key': 'DELETE'}))
        self.assertIn('默认 Delete', text)
        self.assertIn('不会显示具体按键', text)
        self.assertIn('Ctrl/Alt/Shift/Win 不能单独', text)
        self.assertIn('锁屏后请用 Windows 密码解锁', text)
        self.assertNotIn('Ctrl+Alt+F10', text)


if __name__ == '__main__':
    unittest.main()
