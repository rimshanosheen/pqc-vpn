; Run by the Windows installer after the app's files are in place
; (tauri.installer.conf.json). Installs WireGuard for Windows if the PC does
; not have it: the app drives wireguard.exe and wg.exe (wg_tunnel.rs).
; Uninstalling QryptVPN leaves WireGuard alone, since other tunnels may use it.

!macro NSIS_HOOK_POSTINSTALL
  ${IfNot} ${FileExists} "$PROGRAMFILES64\WireGuard\wireguard.exe"
    DetailPrint "Installing WireGuard..."
    ExecWait '"$SYSDIR\msiexec.exe" /i "$INSTDIR\wireguard.msi" /qn /norestart DO_NOT_LAUNCH=1' $0
    ; 3010: installed, restart recommended.
    ${If} $0 <> 0
    ${AndIf} $0 <> 3010
      DetailPrint "WireGuard setup failed (code $0)"
      MessageBox MB_OK|MB_ICONEXCLAMATION "QryptVPN is installed, but WireGuard could not be (code $0).$\r$\n$\r$\nInstall it from https://www.wireguard.com/install/ before you connect." /SD IDOK
    ${EndIf}
  ${EndIf}
!macroend

; The kill switch can outlive the app, so removing the app must remove it too.
; The app is closed first, or a running session would put it straight back.
!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro CheckIfAppIsRunning "${MAINBINARYNAME}.exe" "${PRODUCTNAME}"
  ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --restore-internet' $0
  ${If} $0 <> 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "QryptVPN could not restore your internet connection (code $0).$\r$\n$\r$\nIf you are offline, restart this computer." /SD IDOK
  ${EndIf}
!macroend
