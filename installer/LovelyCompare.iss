; LovelyCompare Inno Setup 6 Windows Installer Script
; Packages release binary, multi-size icon, README, and Explorer context menu scripts.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#define MyAppName "LovelyCompare"
#define MyAppPublisher "LovelyCompare Contributors"
#define MyAppURL "https://github.com/LovelyCompare/LovelyCompare"
#define MyAppExeName "lovelycompare.exe"

[Setup]
AppId={{8F6C3D2A-7B14-4C91-9A55-2E84B6D019F4}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\README.md
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=LovelyCompare-Setup-{#MyAppVersion}-x64
SetupIconFile=..\assets\lovelycompare.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "addtopath"; Description: "Add LovelyCompare to user PATH (enables `lovelycompare` CLI & git difftool/mergetool)"; GroupDescription: "System Integration:"
Name: "contextmenu"; Description: "Register Windows Explorer right-click compare menu (HKCU)"; GroupDescription: "System Integration:"

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\lovelycompare.ico"; DestDir: "{app}\assets"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\scripts\register-windows-context-menu.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\scripts\unregister-windows-context-menu.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\lovelycompare.ico"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\lovelycompare.ico"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\scripts\register-windows-context-menu.ps1"" -ExePath ""{app}\{#MyAppExeName}"""; Flags: runhidden waituntilterminated; Tasks: contextmenu; StatusMsg: "Registering Windows Explorer context menu..."
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File ""{app}\scripts\unregister-windows-context-menu.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "UnregisterLovelyCompareContextMenu"

[Code]
const
  EnvRegKey = 'Environment';

function NormalizePathSegment(const Value: string): string;
begin
  Result := Trim(Value);
  while (Length(Result) > 1) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

procedure AddAppToUserPath(const AppDir: string);
var
  CurrentPath, NormApp, UpperCurrent, UpperNorm, NewPath: string;
begin
  NormApp := NormalizePathSegment(AppDir);
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvRegKey, 'Path', CurrentPath) then
    CurrentPath := '';

  UpperCurrent := ';' + Uppercase(CurrentPath) + ';';
  UpperNorm := ';' + Uppercase(NormApp) + ';';
  if Pos(UpperNorm, UpperCurrent) > 0 then
    Exit;

  if CurrentPath = '' then
    NewPath := NormApp
  else if CurrentPath[Length(CurrentPath)] = ';' then
    NewPath := CurrentPath + NormApp
  else
    NewPath := CurrentPath + ';' + NormApp;

  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvRegKey, 'Path', NewPath);
end;

procedure RemoveAppFromUserPath(const AppDir: string);
var
  CurrentPath, NormApp, Entry, Remaining, NewPath: string;
  SepPos: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvRegKey, 'Path', CurrentPath) then
    Exit;

  NormApp := Uppercase(NormalizePathSegment(AppDir));
  Remaining := CurrentPath;
  NewPath := '';

  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if (Trim(Entry) <> '') and (Uppercase(NormalizePathSegment(Entry)) <> NormApp) then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
    end;
  end;

  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvRegKey, 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddAppToUserPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveAppFromUserPath(ExpandConstant('{app}'));
end;
