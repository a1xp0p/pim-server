#ifndef Version
  #error Передайте версию через /DVersion
#endif
[Setup]
AppId=com.a1xp0p.pim.server
AppName=PIM Server
AppVersion={#Version}
AppPublisher=a1xp0p
AppPublisherURL=https://github.com/a1xp0p/pim-server
VersionInfoVersion={#Version}.0
DefaultDirName={code:ProgramPath}
DisableDirPage=no
UsePreviousAppDir=no
DisableProgramGroupPage=yes
DisableWelcomePage=no
DirExistsWarning=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
SetupIconFile=panel.ico
UninstallDisplayIcon={app}\panel.ico
OutputDir=target\package
OutputBaseFilename=pim-server-{#Version}-windows-x64-setup
Compression=lzma2/normal
SolidCompression=yes
CloseApplications=no
RestartApplications=no
AllowNetworkDrive=no
AllowUNCPath=no
SetupMutex=PIMServerSetup
ShowLanguageDialog=no
[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
; Обе программы создаёт помощник из одной проверенной копии сервера.
Source: "target\release\pim-server.exe"; Flags: dontcopy

; Оба ярлыка используют общий многоразмерный значок без изменения пути запуска.
Source: "panel.ico"; DestDir: "{app}"; Flags: ignoreversion

; Версионное имя позволяет старому помощнику дождаться конца установки.
; Код задания хранится отдельно от каталога данных и недоступен службе на запись.
Source: "target\release\pim-server.exe"; DestDir: "{commoncf64}\PIM Server Update"; DestName: "runner-{#Version}.exe"; Flags: ignoreversion

[Registry]
Root: HKLM; Subkey: "SOFTWARE\Classes\pim-server-folder"; ValueType: string; ValueData: "URL:PIM Server folder"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Classes\pim-server-folder"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "SOFTWARE\Classes\pim-server-folder\shell\open\command"; ValueType: string; ValueData: """{app}\pim-control.exe"" request-folder"

[Icons]
Name: "{commondesktop}\PIM Server — Панель управления"; Filename: "{app}\pim-control.exe"; Parameters: "open-panel"; IconFilename: "{app}\panel.ico"; WorkingDir: "{app}"; Flags: runminimized
Name: "{commonprograms}\PIM Server — Панель управления"; Filename: "{app}\pim-control.exe"; Parameters: "open-panel"; IconFilename: "{app}\panel.ico"; WorkingDir: "{app}"; Flags: runminimized

[UninstallDelete]
Type: files; Name: "{app}\pim-control.exe"
Type: files; Name: "{app}\pim-server.exe"
Type: files; Name: "{app}\panel.addr"

[Code]
const
  UpdateJob = 'PIM Server Update';
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\PIMServer';
var
  Existing, Notice: String;
  DataPage: TInputDirWizardPage;
  Extracted, Applied: Boolean;

function ServicePath(): String;
var
  Image, Suffix: String;
begin
  Result := '';
  if not RegKeyExists(HKLM, ServiceKey) then exit;
  Suffix := '\pim-control.exe" service';
  if not RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', Image) or
     (Copy(Image, 1, 1) <> '"') or
     (CompareText(Copy(Image, Length(Image)-Length(Suffix)+1, Length(Suffix)), Suffix) <> 0) then
    RaiseException('Не удалось определить путь службы PIMServer. Установка остановлена.');
  Result := Copy(Image, 2, Length(Image)-Length(Suffix)-1);
  if (Length(Result) < 4) or (Pos('"', Result) > 0) then
    RaiseException('Проверьте путь службы PIMServer.');
end;

function ProgramPath(Param: String): String;
begin
  Result := Existing;
  if Result = '' then Result := ExpandConstant('{autopf}\PIM Server');
end;

function InitializeSetup(): Boolean;
begin
  Existing := ServicePath();
  Result := (ExpandConstant('{param:PIMUPDATE|0}') <> '1') or (Existing <> '');
end;

procedure InitializeWizard();
begin
  DataPage := CreateInputDirPage(wpSelectDir, 'Где хранить данные сервера?',
    'Выберите отдельную папку на локальном диске.',
    'Пустая папка создаст новую базу. Для переноса укажите папку с копией данных остановленного PIM Server. Не выбирайте папку программ.', False, '');
  DataPage.Add('Папка данных');
  DataPage.Values[0] := ExpandConstant('{param:DATADIR|{commonappdata}\PIM Server\Data}');
  if Existing <> '' then begin
    WizardForm.WelcomeLabel1.Caption := 'Обновление PIM Server до {#Version}';
    WizardForm.WelcomeLabel2.Caption := 'Обнаружена служба PIMServer в каталоге' + #13#10 + Existing + #13#10#13#10 +
      'Мастер остановит службу, обновит сервер и панель, затем запустит службу. Подключения временно прервутся.' + #13#10#13#10 +
      'Настройки, ключ администратора и путь к данным сохранятся. Перед обновлением сделайте резервную копию данных.';
  end;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (Existing <> '') and ((PageID = wpSelectDir) or (PageID = DataPage.ID));
end;

function UpdateReadyMemo(Space, NewLine, UserInfo, DirInfo, TypeInfo, Components, GroupInfo, TasksInfo: String): String;
begin
  if Existing = '' then
    Result := DirInfo + NewLine + NewLine + 'Папка данных' + NewLine + Space + DataPage.Values[0] + NewLine +
      'Клиенты — 127.0.0.1:8940. Панель — 127.0.0.1:48884.'
  else
    Result := 'Обновление службы PIMServer' + NewLine + Space + Existing + NewLine +
      'Мастер автоматически остановит и запустит службу. Папка данных и параметры подключения сохранятся.';
  Result := Result + NewLine + NewLine + 'На рабочем столе появится ярлык панели управления.';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Root, Data, Report, Params: String;
  Raw: AnsiString;
  Code: Integer;
begin
  Result := '';
  if Applied then exit;
  Root := WizardDirValue;
  if (CompareText(ServicePath(), Existing) <> 0) or
      ((Existing <> '') and (CompareText(Existing, Root) <> 0)) then begin
    Result := 'Путь службы изменился. Откройте мастер заново без параметра /DIR.';
    exit;
  end;
  if Existing <> '' then Data := '--update' else Data := RemoveBackslashUnlessRoot(DataPage.Values[0]);
  if (Pos('"', Data) > 0) or (Pos('"', Root) > 0) or (Length(Data) < 4) then begin
    Result := 'Проверьте пути установки и данных.';
    exit;
  end;
  // Не выдаём службе право изменения каталога привилегированного помощника.
  if (Pos(Uppercase(AddBackslash(Root)),Uppercase(ExpandConstant('{commoncf64}\PIM Server Update\'))) = 1) or
     (Pos(Uppercase(AddBackslash(Data)),Uppercase(ExpandConstant('{commoncf64}\PIM Server Update\'))) = 1) then begin
    Result := 'Выберите папки за пределами каталога помощника обновления.';
    exit;
  end;
  if not Extracted then begin
    ExtractTemporaryFile('pim-server.exe');
    Extracted := True;
  end;
  Report := ExpandConstant('{tmp}\setup-result.txt');
  DeleteFile(Report);
  Params := 'setup-install "' + Root + '" "' + Data + '" "' + Report + '"';
  WizardForm.PreparingLabel.Caption := 'Настройка службы PIMServer. Дождитесь окончания запуска…';
  if not Exec(ExpandConstant('{tmp}\pim-server.exe'), Params, ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, Code) then begin
    Result := SysErrorMessage(Code);
    exit;
  end;
  Notice := '';
  if LoadStringFromFile(Report, Raw) then Notice := UTF8Decode(Raw);
  if Code <> 0 then begin
    Result := 'Не удалось установить PIM Server. ' + Notice;
    exit;
  end;
  Applied := True;
end;

procedure CurPageChanged(PageID: Integer);
begin
  if PageID = wpFinished then begin
    WizardForm.FinishedLabel.AutoSize := True;
    WizardForm.FinishedLabel.Caption := 'Откройте панель ярлыком на рабочем столе. Ключ для входа находится в файле' + #13#10 + ExpandConstant('{app}\state\admin.key') + #13#10#13#10 + Notice;
  end;
end;

// Задание без триггеров и подстановок параметров. Службе PIMServer
// разрешаем только чтение и запуск. Код проверяет подпись до выполнения EXE.
procedure CurStepChanged(Step: TSetupStep);
var
  Scheduler, Folder, Definition, Action, Registered, NoPassword: Variant;
  Problem: String;
  Access: String;
begin
  if Step <> ssPostInstall then exit;
  try
    Scheduler := CreateOleObject('Schedule.Service');
    Scheduler.Connect();
    Folder := Scheduler.GetFolder('\');
    Definition := Scheduler.NewTask(0);
    Definition.RegistrationInfo.Description := 'Установка подписанного обновления по запросу панели PIM Server';
    // SID не зависит от языка Windows. Для служебной учётной записи пароль пуст.
    Definition.Principal.UserId := 'S-1-5-18';
    Definition.Principal.LogonType := 5;
    Definition.Settings.AllowDemandStart := True;
    Definition.Settings.DisallowStartIfOnBatteries := False;
    Definition.Settings.StopIfGoingOnBatteries := False;
    Definition.Settings.ExecutionTimeLimit := 'PT15M';
    Definition.Settings.MultipleInstances := 2;
    Action := Definition.Actions.Create(0);
    Action.Path := ExpandConstant('{commoncf64}\PIM Server Update\runner-{#Version}.exe');
    Action.WorkingDirectory := ExpandConstant('{commoncf64}\PIM Server Update');
    Action.Arguments := 'apply-update "' + ExpandConstant('{app}\state') + '"';
    Access := 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;S-1-5-80-3573851019-1529170799-3366933107-3039299163-1257037879)';
    // Оставляем Variant пустым (VT_EMPTY). VT_NULL Планировщик может отклонить.
    Registered := Folder.RegisterTaskDefinition(UpdateJob, Definition, 6, 'S-1-5-18', NoPassword, 5, Access);
    // Заново читаем сохранённое задание, не запуская обновление.
    Registered := Folder.GetTask(UpdateJob);
    if not Registered.Enabled then RaiseException('Задание отключено.');
    if CompareText(Registered.Definition.Actions.Item(1).Path, Action.Path) <> 0 then
      RaiseException('Не совпадает путь помощника обновления.');
    Access := Registered.GetSecurityDescriptor(4);
    if Pos('S-1-5-80-3573851019-1529170799-3366933107-3039299163-1257037879', Access) = 0 then
      RaiseException('Отсутствуют права службы PIMServer.');
    Log('Зарегистрировано задание ' + Registered.Name);
  except
    Problem := 'Служба установлена, но обновление через панель недоступно. Задание PIM Server Update: ' + GetExceptionMessage;
    Notice := Notice + #13#10 + Problem;
    Log(Problem);
    if not WizardSilent then MsgBox(Problem, mbError, MB_OK);
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := (ServicePath() = '') or (CompareText(ServicePath(), ExpandConstant('{app}')) = 0);
  if not Result then MsgBox('Путь службы изменился. Удаление отменено.', mbError, MB_OK);
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
var Code: Integer;
    Scheduler, Folder: Variant;
begin
  if Step = usUninstall then begin
    try
      Scheduler := CreateOleObject('Schedule.Service');
      Scheduler.Connect();
      Folder := Scheduler.GetFolder('\');
      Folder.DeleteTask(UpdateJob, 0);
    except
      Log(GetExceptionMessage);
    end;
  end;
  if (Step = usUninstall) and (ServicePath() <> '') then
    if not Exec(ExpandConstant('{app}\pim-control.exe'), 'setup-remove', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      RaiseException('Не удалось остановить и удалить службу PIMServer.');
end;
