"""Present removable interfaces used by Sentinel's USB/HID/WPD rules.

Read-only SetupAPI enumeration. Whitelist values remain exact interface paths,
the same values received by WM_DEVICECHANGE / the portable-device poller.
"""
from __future__ import annotations

import ctypes as ct
from ctypes import wintypes as wt
import uuid
import re
import struct

USB_DEVICE_GUID = 'a5dcbf10-6530-11d2-901f-00c04fb951ed'

INTERFACES = (
    ('53f5630d-b6bf-11d0-94f2-00a0c91efb8b', '存储设备'),
    ('4d1e55b2-f16f-11cf-88cb-001111000030', '键盘 / 鼠标等输入设备'),
    ('6bdd1fc6-810f-11d0-bec7-08002be2092f', '手机 / 相机等便携设备'),
    ('cac88484-7515-4c03-82e6-71a87abac361', 'USB 网卡 / 网络共享'),
)

# Standard HID top-level usages, independent of model names and user remarks.
HID_ROLES = {(1, 2): '鼠标', (1, 6): '键盘', (1, 4): '游戏控制器',
             (1, 5): '游戏控制器', (1, 8): '多轴控制器'}

# USB product strings are often model codes (e.g. PKM110) rather than names a
# person can recognise. Only all-caps codes containing a digit qualify, so
# ordinary product names are never rewritten by the cached-name lookup.
MODEL_CODE = re.compile(r'^(?=.*\d)[A-Z0-9][A-Z0-9_-]{2,23}$')
USB_PHYSICAL_ID = re.compile(r'^USB\\VID_([0-9A-F]{4})&PID_[0-9A-F]{4}\\([^\\]+)$', re.I)


class GUID(ct.Structure):
    _fields_ = [('data', ct.c_ubyte * 16)]

    @classmethod
    def parse(cls, value):
        return cls.from_buffer_copy(uuid.UUID(value).bytes_le)


class InterfaceData(ct.Structure):
    _fields_ = [('cbSize', wt.DWORD), ('guid', GUID), ('flags', wt.DWORD), ('reserved', ct.c_size_t)]


class DeviceInfo(ct.Structure):
    _fields_ = [('cbSize', wt.DWORD), ('guid', GUID), ('devinst', wt.DWORD), ('reserved', ct.c_size_t)]


class PropertyKey(ct.Structure):
    _fields_ = [('guid', GUID), ('pid', wt.DWORD)]


def removable_parent(nodes):
    """Only physically removable devices on supported external buses qualify.

    A USB controller/hub ancestor is never enough: its own node must have the
    REMOVABLE capability. Internal PCI/ACPI devices and software nodes are excluded.
    """
    candidates = []
    for node in nodes:
        ident = node['id'].upper()
        caps = node.get('capabilities', 0)
        if caps & 4 and ident.startswith(('USB\\VID_', 'USBSTOR\\', 'BTHENUM\\', 'SCSI\\DISK', 'SD\\', 'SDSTOR\\')):
            candidates.append(node)
    # USB physical function groups HID collections and storage volumes together.
    usb = [n for n in candidates if n['id'].upper().startswith('USB\\VID_') and '&MI_' not in n['id'].upper()]
    return usb[0] if usb else candidates[0] if candidates else None


class InventoryAPI:
    def __init__(self):
        self._chains = {}
        self._interfaces = {}
        self.setup = ct.WinDLL('setupapi', use_last_error=True)
        self.cm = ct.WinDLL('cfgmgr32', use_last_error=True)
        self.setup.SetupDiGetClassDevsW.argtypes = [ct.POINTER(GUID), wt.LPCWSTR, wt.HWND, wt.DWORD]
        self.setup.SetupDiGetClassDevsW.restype = wt.HANDLE
        self.setup.SetupDiEnumDeviceInterfaces.argtypes = [wt.HANDLE, ct.c_void_p, ct.POINTER(GUID), wt.DWORD, ct.POINTER(InterfaceData)]
        self.setup.SetupDiEnumDeviceInterfaces.restype = wt.BOOL
        self.setup.SetupDiEnumDeviceInfo.argtypes = [wt.HANDLE, wt.DWORD, ct.POINTER(DeviceInfo)]
        self.setup.SetupDiEnumDeviceInfo.restype = wt.BOOL
        self.setup.SetupDiGetDeviceInterfaceDetailW.argtypes = [wt.HANDLE, ct.POINTER(InterfaceData), ct.c_void_p, wt.DWORD, ct.POINTER(wt.DWORD), ct.POINTER(DeviceInfo)]
        self.setup.SetupDiGetDeviceInterfaceDetailW.restype = wt.BOOL
        self.setup.SetupDiDestroyDeviceInfoList.argtypes = [wt.HANDLE]
        self.setup.SetupDiDestroyDeviceInfoList.restype = wt.BOOL
        self.cm.CM_Get_Parent.argtypes = [ct.POINTER(wt.DWORD), wt.DWORD, wt.ULONG]
        self.cm.CM_Get_Parent.restype = wt.ULONG
        self.cm.CM_Get_Device_IDW.argtypes = [wt.DWORD, wt.LPWSTR, wt.ULONG, wt.ULONG]
        self.cm.CM_Get_Device_IDW.restype = wt.ULONG
        self.cm.CM_Get_DevNode_Registry_PropertyW.argtypes = [wt.DWORD, wt.ULONG, ct.POINTER(wt.ULONG), ct.c_void_p, ct.POINTER(wt.ULONG), wt.ULONG]
        self.cm.CM_Get_DevNode_Registry_PropertyW.restype = wt.ULONG
        self.cm.CM_Get_DevNode_PropertyW.argtypes = [wt.DWORD, ct.POINTER(PropertyKey), ct.POINTER(wt.ULONG), ct.c_void_p, ct.POINTER(wt.ULONG), wt.ULONG]
        self.cm.CM_Get_DevNode_PropertyW.restype = wt.ULONG
        self.kernel = ct.WinDLL('kernel32', use_last_error=True)
        self.kernel.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
        self.kernel.CreateFileW.restype = wt.HANDLE
        self.kernel.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ct.c_void_p, wt.DWORD, ct.c_void_p, wt.DWORD, ct.POINTER(wt.DWORD), ct.c_void_p]
        self.kernel.DeviceIoControl.restype = wt.BOOL
        self.kernel.CloseHandle.argtypes = [wt.HANDLE]
        self.kernel.GetLogicalDriveStringsW.argtypes = [wt.DWORD, wt.LPWSTR]
        self.kernel.GetVolumeInformationW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD, ct.c_void_p, ct.c_void_p, ct.c_void_p, wt.LPWSTR, wt.DWORD]
        # 设备集合在两次插拔之间不变：缓存存储映射与类节点，避免每次对账重做 IOCTL。
        self._storage_cache = None
        self._class_cache = {}

    def invalidate(self):
        """设备变化后清空全部缓存；下一次枚举重新读取。"""
        self._interfaces.clear()
        self._chains.clear()
        self._storage_cache = None
        self._class_cache.clear()

    def ioctl(self, path, code, request=b''):
        handle = self.kernel.CreateFileW(path, 0, 7, None, 3, 0, None)
        if handle == ct.c_void_p(-1).value:
            return b''
        try:
            output = ct.create_string_buffer(8192)
            count = wt.DWORD()
            data = ct.create_string_buffer(request) if request else None
            if self.kernel.DeviceIoControl(handle, code, data, len(request), output, len(output), ct.byref(count), None):
                return output.raw[:count.value]
            return b''
        finally:
            self.kernel.CloseHandle(handle)

    def storage_mapping(self):
        if self._storage_cache is not None:
            return self._storage_cache
        disks = {}
        for path, nodes in self.interfaces('53f56307-b6bf-11d0-94f2-00a0c91efb8b'):
            number = self.ioctl(path, 0x2D1080)
            descriptor = self.ioctl(path, 0x2D1400, bytes(12))
            if len(number) < 12 or len(descriptor) < 32:
                continue
            bus = struct.unpack_from('<I', descriptor, 28)[0]
            # USB, SD and MMC, excluding internal boot/system buses.
            if bus not in (7, 12, 13):
                continue
            physical = removable_parent(nodes)
            if not physical:
                # USB storage exposed as SCSI can lack REMOVABLE on its nodes.
                physical = next((n for n in nodes if n['id'].upper().startswith('USB\\VID_') and '&MI_' not in n['id'].upper()), None)
            if physical:
                disk_number = struct.unpack_from('<I', number, 4)[0]
                disks[disk_number] = dict(physical, disk_name=nodes[0]['name'])
        mounts = {}
        buf = ct.create_unicode_buffer(1024)
        self.kernel.GetLogicalDriveStringsW(len(buf), buf)
        for drive in buf[:].split('\x00'):
            if not drive:
                continue
            extents = self.ioctl('\\\\.\\' + drive.rstrip('\\'), 0x560000)
            if len(extents) < 32:
                continue
            disk_num = struct.unpack_from('<I', extents, 8)[0]
            if disk_num not in disks:
                continue
            label = ct.create_unicode_buffer(260)
            filesystem = ct.create_unicode_buffer(40)
            self.kernel.GetVolumeInformationW(drive, label, len(label), None, None, None, filesystem, len(filesystem))
            length = struct.unpack_from('<q', extents, 24)[0]
            mounts.setdefault(disk_num, []).append({'drive': drive[:2], 'label': label.value, 'bytes': length, 'filesystem': filesystem.value})
        mapping = {}
        for path, _ in self.interfaces(INTERFACES[0][0]):
            extents = self.ioctl(path, 0x560000)
            if len(extents) < 32:
                continue
            disk_num = struct.unpack_from('<I', extents, 8)[0]
            if disk_num in disks:
                mapping[path.lower()] = dict(disks[disk_num], mounts=mounts.get(disk_num, []))
        self._storage_cache = mapping
        return mapping

    def bus_name(self, devinst):
        key = PropertyKey(GUID.parse('540b947e-8b40-45bc-a8a2-6a0b894cbda2'), 4)
        kind, size = wt.ULONG(), wt.ULONG(4096)
        buf = ct.create_string_buffer(size.value)
        if self.cm.CM_Get_DevNode_PropertyW(devinst, ct.byref(key), ct.byref(kind), buf, ct.byref(size), 0) == 0 and kind.value == 18:
            return ct.wstring_at(buf)
        return ''

    def cached_mtp_name(self, device_id):
        """Return the phone name Windows cached for the same physical device in MTP mode.

        A phone used only for USB tethering exposes just its model code (PKM110).
        The same serial number is registered under the MTP function after any
        file-transfer session, where Windows stores the phone's own friendly
        name (OPPO Reno13). Read-only HKLM lookup; unknown devices return ''.
        """
        match = USB_PHYSICAL_ID.match(str(device_id or ''))
        if not match:
            return ''
        try:
            import winreg
        except ImportError:
            return ''
        vid, serial = match.group(1).upper(), match.group(2)
        try:
            root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SYSTEM\CurrentControlSet\Enum\USB')
        except OSError:
            return ''
        try:
            index = 0
            while index < 2048:
                try:
                    key_name = winreg.EnumKey(root, index)
                except OSError:
                    break
                index += 1
                if not key_name.upper().startswith('VID_%s&PID_' % vid) or '&MI_' in key_name.upper():
                    continue
                try:
                    node = winreg.OpenKey(root, key_name + '\\' + serial)
                except OSError:
                    continue
                try:
                    friendly = self._reg_text(node, 'FriendlyName')
                    service = self._reg_text(node, 'Service')
                finally:
                    winreg.CloseKey(node)
                # WUDFWpdMtp is the inbox MTP driver; other functions on the
                # same serial (ADB, RNDIS) do not carry the phone's own name.
                if service.casefold() != 'wudfwpdmtp' or not friendly:
                    continue
                if friendly.startswith('@') or MODEL_CODE.match(friendly):
                    continue
                return friendly
        finally:
            winreg.CloseKey(root)
        return ''

    @staticmethod
    def _reg_text(key, name):
        import winreg
        try:
            value, kind = winreg.QueryValueEx(key, name)
        except OSError:
            return ''
        return value.strip() if isinstance(value, str) and kind in (1, 2) else ''

    def property(self, devinst, prop, numeric=False):
        size = wt.ULONG(4096)
        kind = wt.ULONG()
        buf = ct.create_string_buffer(size.value)
        if self.cm.CM_Get_DevNode_Registry_PropertyW(devinst, prop, ct.byref(kind), buf, ct.byref(size), 0) != 0:
            return 0 if numeric else ''
        return ct.cast(buf, ct.POINTER(wt.DWORD)).contents.value if numeric else ct.wstring_at(buf)

    def nodes(self, devinst):
        if devinst in self._chains:
            return self._chains[devinst]
        original = devinst
        nodes = []
        seen = set()
        for _ in range(16):
            if devinst in self._chains:
                nodes.extend(self._chains[devinst])
                break
            if devinst in seen:
                break
            seen.add(devinst)
            ident = ct.create_unicode_buffer(1024)
            if self.cm.CM_Get_Device_IDW(devinst, ident, len(ident), 0) != 0:
                break
            nodes.append({'id': ident.value, 'capabilities': self.property(devinst, 0x10, True),
                          'name': self.property(devinst, 0xD) or self.bus_name(devinst) or self.property(devinst, 1),
                          'device_class': self.property(devinst, 8),
                          'service': self.property(devinst, 4),
                          'manufacturer': self.property(devinst, 0xC),
                          'location': self.property(devinst, 0xE)})
            parent = wt.DWORD()
            if self.cm.CM_Get_Parent(ct.byref(parent), devinst, 0) != 0:
                break
            devinst = parent.value
        self._chains[original] = nodes
        return nodes

    def interfaces(self, guid_text):
        if guid_text in self._interfaces:
            return self._interfaces[guid_text]
        guid = GUID.parse(guid_text)
        handle = self.setup.SetupDiGetClassDevsW(ct.byref(guid), None, None, 0x12)  # PRESENT | DEVICEINTERFACE
        if handle == ct.c_void_p(-1).value:
            raise ct.WinError(ct.get_last_error())
        result = []
        try:
            index = 0
            while index < 512:
                data = InterfaceData()
                data.cbSize = ct.sizeof(data)
                if not self.setup.SetupDiEnumDeviceInterfaces(handle, None, ct.byref(guid), index, ct.byref(data)):
                    err = ct.get_last_error()
                    if err == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise ct.WinError(err)
                required = wt.DWORD()
                info = DeviceInfo()
                info.cbSize = ct.sizeof(info)
                self.setup.SetupDiGetDeviceInterfaceDetailW(handle, ct.byref(data), None, 0, ct.byref(required), None)
                if required.value < 8 or required.value > 65536:
                    raise RuntimeError('Invalid device interface buffer size')
                detail = ct.create_string_buffer(required.value)
                ct.cast(detail, ct.POINTER(wt.DWORD)).contents.value = 8 if ct.sizeof(ct.c_void_p) == 8 else 6
                if not self.setup.SetupDiGetDeviceInterfaceDetailW(handle, ct.byref(data), detail, required.value, None, ct.byref(info)):
                    raise ct.WinError(ct.get_last_error())
                path = ct.wstring_at(ct.addressof(detail) + 4)
                result.append((path, self.nodes(info.devinst)))
                index += 1
            else:
                raise RuntimeError('Device interface limit exceeded')
        finally:
            self.setup.SetupDiDestroyDeviceInfoList(handle)
        self._interfaces[guid_text] = result
        return result

    def class_nodes(self, guid_text):
        """Present device nodes of a setup class, including sibling USB functions."""
        if guid_text in self._class_cache:
            return self._class_cache[guid_text]
        guid = GUID.parse(guid_text) if guid_text else None
        handle = self.setup.SetupDiGetClassDevsW(ct.byref(guid) if guid else None, None, None, 2 if guid else 6)
        if handle == ct.c_void_p(-1).value:
            raise ct.WinError(ct.get_last_error())
        result = []
        try:
            for index in range(4096):
                info = DeviceInfo()
                info.cbSize = ct.sizeof(info)
                if not self.setup.SetupDiEnumDeviceInfo(handle, index, ct.byref(info)):
                    if ct.get_last_error() == 259:
                        break
                    raise ct.WinError(ct.get_last_error())
                result.append(self.nodes(info.devinst))
            else:
                raise RuntimeError('Device node limit exceeded')
        finally:
            self.setup.SetupDiDestroyDeviceInfoList(handle)
        self._class_cache[guid_text] = result
        return result

    def all_nodes(self):
        return self.class_nodes(None)

    def hid_metadata(self, path):
        handle = self.kernel.CreateFileW(path, 0, 3, None, 3, 0, None)
        if handle == ct.c_void_p(-1).value:
            return {}
        hid = ct.WinDLL('hid')
        hid.HidD_GetPreparsedData.argtypes = [wt.HANDLE, ct.POINTER(ct.c_void_p)]
        hid.HidD_GetPreparsedData.restype = ct.c_ubyte
        hid.HidD_FreePreparsedData.argtypes = [ct.c_void_p]
        hid.HidP_GetCaps.argtypes = [ct.c_void_p, ct.c_void_p]
        hid.HidP_GetCaps.restype = ct.c_long
        data = ct.c_void_p()
        try:
            if not hid.HidD_GetPreparsedData(handle, ct.byref(data)):
                return {}
            caps = ct.create_string_buffer(64)
            if hid.HidP_GetCaps(data, caps) != 0x00110000:
                return {}
            usage, page = struct.unpack_from('<HH', caps.raw)
            return {'usage_page': page, 'usage': usage}
        finally:
            if data:
                hid.HidD_FreePreparsedData(data)
            self.kernel.CloseHandle(handle)


def connected_devices(api=None):
    """One row per physical removable device, with all monitored interfaces."""
    api = api or InventoryAPI()
    groups = {}
    storage = api.storage_mapping() if hasattr(api, 'storage_mapping') else {}
    audio = set()
    primary_roles = {}
    telephony = set()
    if hasattr(api, 'class_nodes'):
        for nodes in api.class_nodes('4d36e96c-e325-11ce-bfc1-08002be10318'):
            parent = removable_parent(nodes)
            if parent:
                audio.add(parent['id'].upper())
    for guid, category in INTERFACES:
        for path, nodes in api.interfaces(guid):
            mapped = storage.get(path.lower())
            physical = mapped or removable_parent(nodes)
            if not physical:
                continue
            # Keyboard aliases may append \kbd; the base HID path also matches
            # the arrival notification received by the core.
            if path.lower().endswith('\\kbd'):
                path = path[:-4]
            key = physical['id'].upper()
            item = groups.setdefault(key, {'id': physical['id'], 'name': physical['name'] or category,
                                           'categories': [], 'interfaces': [], 'functions': [],
                                           'location': physical.get('location', ''),
                                           'manufacturer': physical.get('manufacturer', ''),
                                           'mounts': physical.get('mounts', [])})
            if mapped:
                item['name'] = mapped.get('disk_name') or mapped['name']
                item['mounts'] = mapped.get('mounts', [])
            elif category == '手机 / 相机等便携设备' and nodes[0].get('name'):
                # WPD friendly name (e.g. OPPO Reno13) is clearer than the USB model code.
                item['name'] = nodes[0]['name']
            elif category == 'USB 网卡 / 网络共享':
                function_name = nodes[0].get('name', '')
                item['network_sharing'] = bool(re.search(r'RNDIS|Remote NDIS|Internet Sharing|网络共享', function_name, re.I))
                item['name'] = physical['name'] or function_name or category
            leaf_class = nodes[0].get('device_class', '').casefold()
            leaf_name = nodes[0].get('name', '').casefold()
            function = ('键盘' if leaf_class == 'keyboard' or 'keyboard' in leaf_name or '键盘' in leaf_name
                        else '鼠标' if leaf_class == 'mouse' or 'mouse' in leaf_name or '鼠标' in leaf_name
                        else '存储' if category == '存储设备'
                        else '手机 / 相机' if category == '手机 / 相机等便携设备' else '')
            if category == INTERFACES[1][1] and hasattr(api, 'hid_metadata'):
                caps = api.hid_metadata(path)
                function = HID_ROLES.get((caps.get('usage_page'), caps.get('usage')), function)
                if caps.get('usage_page') == 0x0B:
                    telephony.add(key)
                if caps.get('usage_page') == 0x0D:
                    function = '触控 / 手写设备'
            if function in ('鼠标', '键盘'):
                match = re.search(r'&MI_([0-9A-F]{2})', path + nodes[0]['id'], re.I)
                primary_roles.setdefault(key, []).append((int(match.group(1), 16) if match else 999, function))
            if category == 'USB 网卡 / 网络共享':
                function = 'USB 网卡'
            if function and function not in item['functions']:
                item['functions'].append(function)
            if category not in item['categories']:
                item['categories'].append(category)
            if path.lower() not in [v.lower() for v in item['interfaces']]:
                item['interfaces'].append(path)
            # Interface names describe input functions more precisely than "USB composite device".
            if category != '存储设备' and nodes[0].get('name') and item['name'] in ('USB Composite Device', 'USB 复合设备'):
                item['name'] = nodes[0]['name']
    # Generic USB interfaces cover devices with no storage/HID/WPD/network
    # interface, e.g. audio-only peripherals, cameras, printers and adapters.
    if hasattr(api, 'all_nodes'):
        for path, nodes in api.interfaces(USB_DEVICE_GUID):
            physical = removable_parent(nodes)
            if not physical or not physical['id'].upper().startswith('USB\\VID_'):
                continue
            key = physical['id'].upper()
            if key not in groups:
                groups[key] = {'id': physical['id'], 'name': physical['name'] or 'USB 外设',
                               'categories': [], 'interfaces': [path], 'functions': [],
                               'location': physical.get('location', ''), 'manufacturer': physical.get('manufacturer', ''),
                               'mounts': [], 'generic_usb': True}
            groups[key]['usb_interface'] = path
        for nodes in api.all_nodes():
            physical = removable_parent(nodes)
            if not physical:
                continue
            key = physical['id'].upper()
            item = groups.get(key)
            if item is None:
                continue
            leaf = nodes[0]
            cls = leaf.get('device_class', '').casefold()
            function = {'camera': '摄像头', 'image': '图像设备', 'printer': '打印机',
                        'printqueue': '打印机', 'ports': '串口适配器', 'net': '网络设备'}.get(cls)
            if cls == 'media':
                audio.add(key)
                function = '音频'
            if cls == 'usb' and 'hub' in leaf.get('service', '').casefold():
                function = 'USB 集线器'
            if function and function not in item['functions']:
                item['functions'].append(function)
            if function and item.get('generic_usb') and leaf.get('name') and item['name'] in ('USB Composite Device', 'USB 复合设备'):
                item['name'] = leaf['name']
    rows = list(groups.values())
    for item in rows:
        functions = item['functions']
        # Phones in USB-tethering mode expose only the model code over RNDIS;
        # reuse the friendly name Windows cached for the same device in MTP mode.
        if item.get('network_sharing') and MODEL_CODE.match(item['name']) and hasattr(api, 'cached_mtp_name'):
            friendly = api.cached_mtp_name(item['id'])
            if friendly:
                item['system_name'] = item['name']
                item['name'] = friendly
        if item['id'].upper() in audio:
            item['kind'] = ('USB 耳机 / 通话设备' if item['id'].upper() in telephony or re.search(r'headset|headphone|耳机|耳麦', item['name'], re.I)
                            else 'USB 音频设备')
        elif 'USB 网卡' in functions:
            item['kind'] = 'USB 网卡 / 手机网络共享' if item.get('network_sharing') else 'USB 网卡'
        elif '键盘' in functions and '鼠标' in functions:
            roles = primary_roles.get(item['id'].upper(), [])
            first = min((index for index, role in roles), default=999)
            main = {role for index, role in roles if index == first}
            if first != 999 and main == {'鼠标'}:
                item['kind'] = '鼠标（附带键盘控制接口）'
            elif first != 999 and main == {'键盘'}:
                item['kind'] = '键盘（附带鼠标控制接口）'
            else:
                item['kind'] = '键鼠复合控制设备'
        elif functions:
            item['kind'] = ' / '.join(functions)
        else:
            item['kind'] = 'USB 外设（功能未识别）' if item.get('generic_usb') else '外接控制设备（用途未识别）'
        item['detected_functions'] = list(functions)
        item['classification_basis'] = ('Windows 音频设备树' if item['id'].upper() in audio else
                                        '主 USB 接口的 HID 用途' if primary_roles.get(item['id'].upper()) else
                                        'Windows 设备类与接口功能')
        item['interface_description'] = item['kind']
        if item['kind'].startswith('鼠标'):
            item['kind'] = '鼠标'
        elif item['kind'].startswith('键盘'):
            item['kind'] = '键盘'
        elif '耳机' in item['kind']:
            item['kind'] = '耳机'
        if re.search(r'receiver|接收器', item['name'], re.I):
            item['connection_form'] = '无线接收器'
            if re.fullmatch(r'(?:2[.]4\s*G\s*)?(?:USB\s*)?Wireless Receiver', item['name'], re.I) and item['kind'] in ('键盘', '鼠标'):
                item['system_name'] = item['name']
                item['name'] = '无线' + item['kind']
        item['connection'] = item['location'] or ('蓝牙连接' if item['id'].startswith('BTHENUM') else 'USB / 可移除连接')
        if item['mounts']:
            item['connection'] = '、'.join('%s %s %.0f GB' % (m['drive'], m['label'], m['bytes'] / 1e9) for m in item['mounts'])
            # Windows reports both USB sticks and external SSDs as fixed disks.
            # Do not infer their physical form from DriveType or capacity.
            item['kind'] = '外置 USB 存储'
    return sorted(rows, key=lambda x: (x['name'].casefold(), x['id']))


def uncovered_usb_interfaces(api=None):
    """Only external USB devices without another monitored interface."""
    api = api or InventoryAPI()
    covered = {str(row['id']).upper() for row in api.storage_mapping().values()}
    for guid, _ in INTERFACES:
        for path, nodes in api.interfaces(guid):
            parent = removable_parent(nodes)
            if parent:
                covered.add(parent['id'].upper())
    # Audio devices (headsets/speakers) expose no storage or input role that
    # could read local data; treat them like the inventory does instead of
    # reporting every reconnect as a removable-disk arrival.
    if hasattr(api, 'class_nodes'):
        for nodes in api.class_nodes('4d36e96c-e325-11ce-bfc1-08002be10318'):
            parent = removable_parent(nodes)
            if parent:
                covered.add(parent['id'].upper())
    return [path for path, nodes in api.interfaces(USB_DEVICE_GUID)
            if (parent := removable_parent(nodes)) and parent['id'].upper().startswith('USB\\VID_')
            and parent['id'].upper() not in covered]
