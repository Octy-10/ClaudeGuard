"""Windows IP Helper 事件订阅，不记录地址，不在系统回调中读取网络状态。"""

import ctypes
from ctypes import wintypes

_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)
_api = ctypes.WinDLL("iphlpapi")
_api.CancelMibChangeNotify2.argtypes = [wintypes.HANDLE]
_api.CancelMibChangeNotify2.restype = wintypes.ULONG

MIB_PARAMETER_NOTIFICATION = 0
MIB_ADD_INSTANCE = 1
MIB_DELETE_INSTANCE = 2
_INSTANCE_CHANGES = (MIB_ADD_INSTANCE, MIB_DELETE_INSTANCE)


class NetworkEvents:
    def __init__(self, notify, on_parameter_change=None):
        self._handles = []
        self._notify = notify
        self._on_parameter_change = on_parameter_change
        self._interface_callback = _CALLBACK(self._on_interface_change)
        self._address_callback = _CALLBACK(self._on_address_change)

    def _on_interface_change(self, _context, _row, notification_type: int) -> None:
        if notification_type in _INSTANCE_CHANGES:
            self._notify("网络接口或地址发生变化")
        elif notification_type == MIB_PARAMETER_NOTIFICATION and self._on_parameter_change is not None:
            self._on_parameter_change()

    def _on_address_change(self, _context, _row, notification_type: int) -> None:
        if notification_type in _INSTANCE_CHANGES:
            self._notify("网络接口或地址发生变化")

    def start(self) -> None:
        for name, callback in (
            ("NotifyIpInterfaceChange", self._interface_callback),
            ("NotifyUnicastIpAddressChange", self._address_callback),
        ):
            register = getattr(_api, name)
            register.argtypes = [ctypes.c_ushort, _CALLBACK, ctypes.c_void_p, ctypes.c_ubyte,
                                 ctypes.POINTER(wintypes.HANDLE)]
            register.restype = wintypes.ULONG
            handle = wintypes.HANDLE()
            code = register(0, callback, None, False, ctypes.byref(handle))
            if code:
                raise ctypes.WinError(code)
            self._handles.append(handle)

    def close(self) -> None:
        # 由应用退出线程执行，绝不从通知回调内取消自身。
        while self._handles:
            _api.CancelMibChangeNotify2(self._handles.pop())
