; USBAV-Log 安装钩子：装完自动注册并启动服务，卸前先卸载服务
; 由 tauri.conf.json -> bundle.windows.nsis.installerHooks 引入

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "注册 USBAV-Log 服务..."
  ExecWait '"$INSTDIR\USBAV-Log.exe" --install-service' $0
  ; 授权普通用户可读写数据目录（GUI 与服务共用同一个库）
  ExecWait 'icacls "$PROGRAMDATA\USBAV-Log" /grant *S-1-5-32-545:(OI)(CI)M /T /C /Q' $0
  ; 加固服务：普通用户可查询，不能停止/暂停
  ExecWait '"$INSTDIR\USBAV-Log.exe" --harden-service' $0
  DetailPrint "启动 USBAV-Log 服务..."
  ExecWait 'sc start USBAV-Log' $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "停止并卸载 USBAV-Log 服务..."
  ExecWait 'sc stop USBAV-Log' $0
  ExecWait '"$INSTDIR\USBAV-Log.exe" --remove-service' $0
!macroend
