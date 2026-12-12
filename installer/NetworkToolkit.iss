; Inno Setup 6 script. Run it through build_app.ps1 -Installer, which passes these in:
;   AppVersion  from version.py
;   SourceDir   the folder build made by PyInstaller
;   OutputDir   where the setup goes

#ifndef AppVersion
  #error Run build_app.ps1 -Installer instead of compiling this directly.
#endif

#define AppName "Network Toolkit"
#define AppExe "NetworkToolkit.exe"

[Setup]
; Never change AppId: it is how a newer setup finds the installed copy. updater.py uses it too.
AppId={{381E9D1A-415A-4960-9E99-A2FCF67BDA80}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=NetJanny
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\NetworkToolkit
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=yes
RestartApplications=no
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\extras\app_icon.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
OutputDir={#OutputDir}
OutputBaseFilename=NetworkToolkit-Setup-{#AppVersion}

[Tasks]
Name: desktopicon; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Listed by name so that nothing else lying in the build folder can be shipped.
Source: "{#SourceDir}\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\_internal\*"; DestDir: "{app}\_internal"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
; The AppUserModelID matches scanner_app.py, so taskbar pins survive updates.
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; AppUserModelID: "NetworkToolkit.App"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; AppUserModelID: "NetworkToolkit.App"; Tasks: desktopicon

[UninstallDelete]
; Only there if a setup was killed part-way.
Type: filesandordirs; Name: "{app}\_internal.old"
Type: files; Name: "{app}\{#AppExe}.old"

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent
; Npcap's free licence doesn't allow bundling it.
Filename: "https://npcap.com/#download"; Description: "Open the Npcap download page (recommended for full scans)"; Flags: postinstall shellexec skipifsilent unchecked; Check: NpcapMissing
Filename: "{app}\{#AppExe}"; Flags: nowait runasoriginaluser; Check: IsAppUpdate

[Code]
function OpenProcess(Access: DWORD; Inherit: BOOL; ProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function WaitForSingleObject(Handle: THandle; Milliseconds: DWORD): DWORD;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

var
  Installed, MovedAside: Boolean;

{ Process id of the app that started this update, or 0 when run by hand. }
function UpdatePid: Integer;
begin
  Result := StrToIntDef(ExpandConstant('{param:UPDATEPID|0}'), 0);
end;

function IsAppUpdate: Boolean;
begin
  Result := UpdatePid <> 0;
end;

function NpcapMissing: Boolean;
begin
  Result := not DirExists(ExpandConstant('{sys}\Npcap'));
end;

function InitializeSetup: Boolean;
begin
  { The app closes itself once it sees this. }
  if IsAppUpdate then
    CreateMutex('NetworkToolkitUpdate-' + IntToStr(UpdatePid));
  Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Process: THandle;
begin
  Result := '';
  if not IsAppUpdate then
    Exit;
  Process := OpenProcess($00100000, False, UpdatePid);
  if Process <> 0 then
  begin
    if WaitForSingleObject(Process, 30000) <> 0 then
      Result := 'Network Toolkit did not close.';
    CloseHandle(Process);
  end;
end;

{ Keep the old version until the new one is complete. Starting from an empty folder also
  means libraries dropped by the new version don't linger. }
procedure MoveOldVersionAside;
var
  Libraries, Exe: String;
begin
  Libraries := ExpandConstant('{app}\_internal');
  Exe := ExpandConstant('{app}\{#AppExe}');
  if not DirExists(Libraries) then
    Exit;
  DelTree(Libraries + '.old', True, True, True);
  DeleteFile(Exe + '.old');
  { Windows refuses this while any file inside is in use, so nothing has changed yet. }
  if not RenameFile(Libraries, Libraries + '.old') then
    RaiseException('Network Toolkit is still in use. Close it and try again.');
  MovedAside := True;
  if FileExists(Exe) and not RenameFile(Exe, Exe + '.old') then
    RaiseException('Network Toolkit could not be replaced. Close it and try again.');
end;

procedure RestoreOldVersion;
var
  Libraries, Exe: String;
begin
  Libraries := ExpandConstant('{app}\_internal');
  Exe := ExpandConstant('{app}\{#AppExe}');
  DelTree(Libraries, True, True, True);
  RenameFile(Libraries + '.old', Libraries);
  if FileExists(Exe + '.old') then
  begin
    DeleteFile(Exe);
    RenameFile(Exe + '.old', Exe);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    MoveOldVersionAside
  else if CurStep = ssPostInstall then
  begin
    Installed := True;
    DelTree(ExpandConstant('{app}\_internal.old'), True, True, True);
    DeleteFile(ExpandConstant('{app}\{#AppExe}.old'));
  end;
end;

procedure DeinitializeSetup;
var
  Code: Integer;
  Exe: String;
begin
  if Installed then
    Exit;
  if MovedAside then
    RestoreOldVersion;
  { An update that failed still gives the user their app back. }
  if IsAppUpdate then
  begin
    try
      Exe := ExpandConstant('{app}\{#AppExe}');
      if FileExists(Exe) then
        ExecAsOriginalUser(Exe, '', '', SW_SHOWNORMAL, ewNoWait, Code);
    except
      Log('Could not reopen the app: ' + GetExceptionMessage);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Data: String;
begin
  { After an all-users install, the administrator's profile may not be the user's. }
  if (CurUninstallStep <> usPostUninstall) or IsAdminInstallMode then
    Exit;
  Data := ExpandConstant('{localappdata}\NetworkToolkit');
  DelTree(Data + '\updates', True, True, True);
  if DirExists(Data) and not UninstallSilent then
    if MsgBox('Also delete your Network Toolkit settings, known hostnames, presets and speed test history?',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(Data, True, True, True);
end;
