"""Consent for the current Windows user, shared by setup and the console."""
import sentinel_common as sc
import sentinel_shutdown as shutdown
import sentinel_camsetup as camera


def set_option(key, enabled):
    if key not in ("capture_on_alarm", "capture_webcam") or type(enabled) is not bool:
        return {"ok": False, "error": "不支持的选项"}
    try:
        with shutdown.transaction():
            if sc.checked_document(sc.STATE_PATH, state=True).get("armed"):
                return {"ok": False, "error": "请先解除保护，再修改取证设置。"}
            sc.checked_document(sc.CONFIG_PATH)
        if key == "capture_webcam" and enabled:
            result = camera.install()
            if not result.get("ok"):
                return result
        with shutdown.transaction():
            if sc.checked_document(sc.STATE_PATH, state=True).get("armed"):
                return {"ok": False, "error": "保护已开启，本次更改未保存。"}
            raw = sc.checked_document(sc.CONFIG_PATH)
            raw[key] = enabled
            sc.write_json_atomic(sc.CONFIG_PATH, raw)
        return {"ok": True, key: enabled}
    except (OSError, ValueError):
        return {"ok": False, "error": "无法读取或保存设置，请检查数据目录。"}
