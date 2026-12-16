<#
.SYNOPSIS
    Gestion graphique de l'accès des applications Entra aux boîtes aux lettres Exchange Online
    (Application Access Policies + groupes de sécurité à extension messagerie).

.DESCRIPTION
    - Connexion à Exchange Online (module ExchangeOnlineManagement).
    - Liste des Application Access Policies du tenant (une ligne par application + groupe).
    - Ajout / retrait de boîtes aux lettres dans le groupe de portée d'une politique.
    - Test de l'accès d'une application à une boîte (Test-ApplicationAccessPolicy).
    - Création d'une politique, avec création du groupe de sécurité si besoin.
    Chaque commande Exchange exécutée est inscrite dans le journal en bas de la fenêtre.

.PARAMETER Demo
    Démarre avec des données fictives, sans connexion à un tenant.

.PARAMETER LauncherPath
    Renseigné par Gestion-AccesBoites.exe : chemin de l'exe, pour que l'épinglage à la barre des tâches relance l'exe.

.EXAMPLE
    powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\Gestion-AccesBoites.ps1

.EXAMPLE
    powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\Gestion-AccesBoites.ps1 -Demo
#>
[CmdletBinding()]
param([switch]$Demo, [string]$LauncherPath)

Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

# WPF exige un thread STA : on se relance si besoin.
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne [System.Threading.ApartmentState]::STA) {
    $relaunch = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Demo) { $relaunch += '-Demo' }
    if ($LauncherPath) { $relaunch += @('-LauncherPath', "`"$LauncherPath`"") }
    Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $relaunch
    return
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# Lancée par l'exe, la console est masquée : une erreur avant l'ouverture de la fenêtre doit rester visible.
trap {
    if (-not $script:WindowOpened) {
        [void][System.Windows.MessageBox]::Show(
            "L'application n'a pas pu démarrer.`n`n$($_.Exception.Message)",
            'Accès des applications aux boîtes aux lettres', 'OK', 'Error')
    }
    break
}

# Intégration Windows : console masquée par l'exe, identité propre dans la barre des tâches.
$script:ShellReady = $false
try {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AclShell {
    [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr hwnd, out Rect rect);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }

    public static bool HasVisibleConsole() {
        IntPtr console = GetConsoleWindow();
        return console != IntPtr.Zero && IsWindowVisible(console);
    }

    // La fenêtre de connexion Microsoft (WAM) se centre sur la console. Quand l'exe l'a masquée,
    // on la place sous la fenêtre de l'appli pour que la connexion s'ouvre au centre de l'appli.
    public static void MoveHiddenConsoleUnder(IntPtr hwnd) {
        IntPtr console = GetConsoleWindow();
        if (console == IntPtr.Zero || IsWindowVisible(console)) return;
        Rect r;
        if (!GetWindowRect(hwnd, out r)) return;
        SetWindowPos(console, IntPtr.Zero, r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top, 0x0010 | 0x0004); // NOACTIVATE | NOZORDER
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        void GetCount(out uint count);
        void GetAt(uint index, out PropertyKey key);
        void GetValue(ref PropertyKey key, out PropVariant value);
        void SetValue(ref PropertyKey key, ref PropVariant value);
        void Commit();
    }
    [StructLayout(LayoutKind.Sequential)] struct PropertyKey { public Guid FormatId; public uint PropertyId; }
    [StructLayout(LayoutKind.Explicit)] struct PropVariant {
        [FieldOffset(0)] public ushort VarType;
        [FieldOffset(8)] public IntPtr Pointer;
        [FieldOffset(16)] public IntPtr Padding;
    }
    [DllImport("shell32.dll")] static extern int SHGetPropertyStoreForWindow(IntPtr hwnd, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out IPropertyStore store);
    [DllImport("ole32.dll")] static extern int PropVariantClear(ref PropVariant value);

    static void SetString(IPropertyStore store, uint id, string value) {
        var key = new PropertyKey { FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), PropertyId = id };
        var variant = new PropVariant { VarType = 31, Pointer = Marshal.StringToCoTaskMemUni(value) }; // VT_LPWSTR
        try { store.SetValue(ref key, ref variant); } finally { PropVariantClear(ref variant); }
    }

    // Sans cela, la fenêtre est regroupée avec PowerShell dans la barre des tâches, et l'épingler épinglerait PowerShell.
    public static void SetTaskbarIdentity(IntPtr hwnd, string appId, string relaunchCommand, string displayName, string iconResource) {
        var iid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
        IPropertyStore store;
        if (SHGetPropertyStoreForWindow(hwnd, ref iid, out store) != 0 || store == null) return;
        try {
            SetString(store, 2, relaunchCommand);                       // System.AppUserModel.RelaunchCommand
            SetString(store, 4, displayName);                           // System.AppUserModel.RelaunchDisplayNameResource
            if (!string.IsNullOrEmpty(iconResource)) SetString(store, 3, iconResource); // System.AppUserModel.RelaunchIconResource
            SetString(store, 5, appId);                                 // System.AppUserModel.ID, posé en dernier
            store.Commit();
        }
        finally { Marshal.ReleaseComObject(store); }
    }
}
'@
    $script:ShellReady = $true
}
catch { }

#region ---------- Moteur Exchange (exécuté dans un runspace dédié) ----------
$BackendScript = @'
$InformationPreference = 'Continue'

function Write-Cmd {
    param([string]$Text)
    Write-Information -MessageData $Text -Tags 'CMD'
}

function Format-Arg {
    param($Value)
    if ($Value -is [int]) { return [string]$Value }
    '"' + ([string]$Value -replace '"', '`"') + '"'
}

function Format-Params {
    param($Params)
    $text = ''
    foreach ($key in $Params.Keys) {
        $value = $Params[$key]
        if ($value -is [bool]) {
            if ($value) { $text += " -$key" } else { $text += " -${key}:`$false" }
        }
        elseif ($value -is [array]) {
            $text += " -$key " + ((@($value) | ForEach-Object { Format-Arg $_ }) -join ',')
        }
        else {
            $text += " -$key " + (Format-Arg $value)
        }
    }
    $text
}

function Get-AclErrorText {
    param($ErrorRecord)
    $message = [string]$ErrorRecord.Exception.Message
    if ($message -match "n'est pas reconnu|is not recognized as") {
        return "La session Exchange Online n'est pas active (ou a expiré). Déconnectez-vous puis reconnectez-vous."
    }
    if ($message -match '\|') { $message = ($message -split '\|')[-1] }
    $message.Trim()
}

# Point d'entrée unique appelé par l'interface : ne lève jamais d'exception.
function Invoke-AclCommand {
    param([string]$Name, [hashtable]$Arguments = @{})
    $ErrorActionPreference = 'Stop'
    try {
        $data = & $Name @Arguments
        [pscustomobject]@{ Ok = $true; Data = $data; Error = $null }
    }
    catch {
        [pscustomobject]@{ Ok = $false; Data = $null; Error = (Get-AclErrorText $_) }
    }
}

function ConvertTo-AclRecipient {
    param($Recipient)
    $name = if ($Recipient.DisplayName) { [string]$Recipient.DisplayName } else { [string]$Recipient.Name }
    [pscustomobject]@{
        Name                 = $name
        PrimarySmtpAddress   = [string]$Recipient.PrimarySmtpAddress
        RecipientTypeDetails = [string]$Recipient.RecipientTypeDetails
    }
}

function Get-AclEnvironment {
    $module = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
    $canDisableWam = $false
    $canUseDevice = $false
    if ($module) {
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
        $command = Get-Command Connect-ExchangeOnline
        $canDisableWam = $command.Parameters.ContainsKey('DisableWAM')
        $canUseDevice = $command.Parameters.ContainsKey('Device')
    }
    [pscustomobject]@{
        ModuleInstalled = [bool]$module
        ModuleVersion   = if ($module) { [string]$module.Version } else { $null }
        CanDisableWam   = $canDisableWam
        CanUseDevice    = $canUseDevice
        PSVersion       = $PSVersionTable.PSVersion.ToString()
        PSEdition       = [string]$PSVersionTable.PSEdition
    }
}

function Install-AclModule {
    $nuget = Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue |
        Where-Object { $_.Version -ge [version]'2.8.5.201' }
    if (-not $nuget) {
        Write-Cmd 'Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force'
        $null = Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force -ErrorAction Stop
    }
    Write-Cmd 'Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Force'
    Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    Get-AclEnvironment
}

function Get-AclSession {
    $info = @(Get-ConnectionInformation) | Where-Object { $_.State -eq 'Connected' } | Select-Object -Last 1
    Write-Cmd 'Get-AcceptedDomain'
    $domains = @(Get-AcceptedDomain -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.DomainName; IsDefault = [bool]$_.Default; IsInitial = [bool]$_.InitialDomain }
        })
    $initial = ($domains | Where-Object { $_.IsInitial } | Select-Object -First 1).Name
    if (-not $initial) {
        $initial = ($domains | Where-Object { $_.Name -like '*.onmicrosoft.com' -and $_.Name -notlike '*.mail.onmicrosoft.com' } |
            Select-Object -First 1).Name
    }
    [pscustomobject]@{
        UserPrincipalName = [string]$info.UserPrincipalName
        TenantId          = [string]$info.TenantID
        Tenant            = $initial
        Domains           = $domains
    }
}

function Connect-AclTenant {
    param([string]$UserPrincipalName, [string]$Method = 'Default')
    if (-not $global:AclDemo) { Import-Module ExchangeOnlineManagement -ErrorAction Stop }
    $params = [ordered]@{ ShowBanner = $false }
    if ($UserPrincipalName) { $params.UserPrincipalName = $UserPrincipalName }
    if ($Method -eq 'Browser') { $params.DisableWAM = $true }
    if ($Method -eq 'Device') { $params.Device = $true }
    Write-Cmd ('Connect-ExchangeOnline' + (Format-Params $params))
    Connect-ExchangeOnline @params -ErrorAction Stop
    Get-AclSession
}

function Disconnect-AclTenant {
    Write-Cmd 'Disconnect-ExchangeOnline -Confirm:$false'
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction Stop
    $true
}

function Get-AclPolicies {
    Write-Cmd 'Get-ApplicationAccessPolicy'
    # Sur un tenant sans aucune politique, Exchange ne renvoie pas une liste vide mais une erreur
    # « objet 'OU=...\*' introuvable » (ManagementObjectNotFoundException) : c'est le cas « aucune politique ».
    try {
        $policies = @(Get-ApplicationAccessPolicy -ErrorAction Stop)
    }
    catch {
        $details = "$($_.Exception.Message) $($_.FullyQualifiedErrorId)"
        $notFound = $details -match 'ManagementObjectNotFound|couldn''t be found|introuvable' -and
            $details -notmatch 'is not recognized|n''est pas reconnu'
        if (-not $notFound) { throw }
        Write-Information -MessageData '(aucune politique dans ce tenant : Exchange répond « objet introuvable »)'
        $policies = @()
    }
    $policies | ForEach-Object {
        [pscustomobject]@{
            Identity         = [string]$_.Identity
            AppId            = [string]$_.AppId
            Description      = [string]$_.Description
            AccessRight      = [string]$_.AccessRight
            ScopeName        = [string]$_.ScopeName
            ScopeIdentity    = [string]$_.ScopeIdentity
            ScopeIdentityRaw = [string]$_.ScopeIdentityRaw
            IsValid          = $_.IsValid
        }
    }
}

function Resolve-AclGroup {
    param([string]$ScopeIdentityRaw, [string]$ScopeIdentity, [string]$ScopeName)
    $candidates = @()
    if ($ScopeIdentityRaw -match ';([0-9a-fA-F-]{36})$') { $candidates += $Matches[1] }
    $candidates += $ScopeIdentity, $ScopeName
    foreach ($id in ($candidates | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            $group = Get-DistributionGroup -Identity $id -ErrorAction Stop
            Write-Cmd ('Get-DistributionGroup -Identity ' + (Format-Arg $id))
            return $group
        }
        catch { }
    }
    throw "Le groupe de portée « $ScopeName » est introuvable. Il a peut-être été supprimé ou renommé."
}

function Get-AclScope {
    param([string]$ScopeIdentityRaw, [string]$ScopeIdentity, [string]$ScopeName)
    $group = Resolve-AclGroup -ScopeIdentityRaw $ScopeIdentityRaw -ScopeIdentity $ScopeIdentity -ScopeName $ScopeName
    $groupId = [string]$group.PrimarySmtpAddress
    Write-Cmd ('Get-DistributionGroupMember -Identity ' + (Format-Arg $groupId) + ' -ResultSize Unlimited')
    $members = @(Get-DistributionGroupMember -Identity $groupId -ResultSize Unlimited -ErrorAction Stop |
            ForEach-Object { ConvertTo-AclRecipient $_ })
    [pscustomobject]@{
        Group   = [pscustomobject]@{ Name = [string]$group.Name; PrimarySmtpAddress = $groupId; Guid = [string]$group.Guid }
        Members = $members
    }
}

function Add-AclMembers {
    param([string]$Group, [string[]]$Members)
    foreach ($member in $Members) {
        Write-Cmd ('Add-DistributionGroupMember -Identity ' + (Format-Arg $Group) + ' -Member ' + (Format-Arg $member) + ' -BypassSecurityGroupManagerCheck')
        try {
            Add-DistributionGroupMember -Identity $Group -Member $member -BypassSecurityGroupManagerCheck -ErrorAction Stop
            [pscustomobject]@{ Address = $member; Ok = $true; Note = $null }
        }
        catch {
            if ($_.Exception.Message -match 'MemberAlreadyExists|already a member|déjà membre') {
                [pscustomobject]@{ Address = $member; Ok = $true; Note = 'déjà membre' }
            }
            else {
                [pscustomobject]@{ Address = $member; Ok = $false; Note = (Get-AclErrorText $_) }
            }
        }
    }
}

function Remove-AclMembers {
    param([string]$Group, [string[]]$Members)
    foreach ($member in $Members) {
        Write-Cmd ('Remove-DistributionGroupMember -Identity ' + (Format-Arg $Group) + ' -Member ' + (Format-Arg $member) + ' -BypassSecurityGroupManagerCheck -Confirm:$false')
        try {
            Remove-DistributionGroupMember -Identity $Group -Member $member -BypassSecurityGroupManagerCheck -Confirm:$false -ErrorAction Stop
            [pscustomobject]@{ Address = $member; Ok = $true; Note = $null }
        }
        catch {
            if ($_.Exception.Message -match 'MemberNotFound|isn''t a member|n''est pas membre') {
                [pscustomobject]@{ Address = $member; Ok = $true; Note = 'n''était plus membre' }
            }
            else {
                [pscustomobject]@{ Address = $member; Ok = $false; Note = (Get-AclErrorText $_) }
            }
        }
    }
}

function Test-AclAccess {
    param([string]$AppId, [string[]]$Identities)
    foreach ($identity in $Identities) {
        Write-Cmd ('Test-ApplicationAccessPolicy -Identity ' + (Format-Arg $identity) + ' -AppId ' + (Format-Arg $AppId))
        try {
            $result = Test-ApplicationAccessPolicy -Identity $identity -AppId $AppId -ErrorAction Stop
            $raw = [string]$result.AccessCheckResult
            $state = if ($raw -match '^(Granted|Accord)') { 'Granted' } elseif ($raw -match '^(Denied|Refus)') { 'Denied' } else { 'Unknown' }
            [pscustomobject]@{ Identity = $identity; State = $state; Raw = $raw; Error = $null }
        }
        catch {
            [pscustomobject]@{ Identity = $identity; State = 'Error'; Raw = $null; Error = (Get-AclErrorText $_) }
        }
    }
}

function Find-AclMailboxes {
    param([string]$Query, [string]$Kind = 'Shared', [int]$Limit = 200)
    $types = switch ($Kind) {
        'Shared' { @('SharedMailbox') }
        'User' { @('UserMailbox') }
        default { @('SharedMailbox', 'UserMailbox', 'RoomMailbox', 'EquipmentMailbox') }
    }
    $params = [ordered]@{}
    if ($Query) { $params.Anr = $Query }
    $params.RecipientTypeDetails = $types
    $params.ResultSize = $Limit
    Write-Cmd ('Get-Mailbox' + (Format-Params $params))
    $items = @(Get-Mailbox @params -WarningAction SilentlyContinue -ErrorAction Stop |
            ForEach-Object { ConvertTo-AclRecipient $_ } | Sort-Object Name)
    [pscustomobject]@{ Items = $items; Truncated = ($items.Count -ge $Limit) }
}

function Get-AclGroupChoices {
    Write-Cmd 'Get-DistributionGroup -RecipientTypeDetails MailUniversalSecurityGroup -ResultSize 1000'
    @(Get-DistributionGroup -RecipientTypeDetails MailUniversalSecurityGroup -ResultSize 1000 -WarningAction SilentlyContinue -ErrorAction Stop) |
        Sort-Object Name | ForEach-Object {
            [pscustomobject]@{
                Name               = [string]$_.Name
                PrimarySmtpAddress = [string]$_.PrimarySmtpAddress
                Label              = "$($_.Name)   ·   $($_.PrimarySmtpAddress)"
            }
        }
}

function New-AclPolicy {
    param(
        [string]$AppId, [string]$Description, [string]$AccessRight, [string]$GroupMode,
        [string]$GroupName, [string]$Alias, [string]$PrimarySmtpAddress, [bool]$HideFromAddressLists,
        [string]$ExistingGroup, [int]$RetryDelaySeconds = 10
    )
    if ($GroupMode -eq 'New') {
        $groupParams = [ordered]@{ Name = $GroupName; Alias = $Alias; Type = 'Security'; PrimarySmtpAddress = $PrimarySmtpAddress }
        Write-Cmd ('New-DistributionGroup' + (Format-Params $groupParams))
        $null = New-DistributionGroup @groupParams -ErrorAction Stop
        $scope = $PrimarySmtpAddress
        if ($HideFromAddressLists) {
            Write-Cmd ('Set-DistributionGroup -Identity ' + (Format-Arg $scope) + ' -HiddenFromAddressListsEnabled $true')
            try { Set-DistributionGroup -Identity $scope -HiddenFromAddressListsEnabled $true -ErrorAction Stop }
            catch { Write-Warning "Groupe créé, mais il n'a pas pu être masqué du carnet d'adresses : $(Get-AclErrorText $_)" }
        }
    }
    else {
        $scope = $ExistingGroup
        Write-Cmd ('Get-Recipient -Identity ' + (Format-Arg $scope))
        $recipient = Get-Recipient -Identity $scope -ErrorAction Stop
        if (-not $recipient.IsValidSecurityPrincipal) {
            throw "« $($recipient.Name) » est de type $($recipient.RecipientTypeDetails) : ce n'est pas un groupe de sécurité valide (IsValidSecurityPrincipal = False). Choisissez un groupe de sécurité à extension messagerie."
        }
    }

    $policyParams = [ordered]@{ AppId = $AppId; PolicyScopeGroupId = $scope; AccessRight = $AccessRight; Description = $Description }
    $attempt = 0
    while ($true) {
        $attempt++
        Write-Cmd ('New-ApplicationAccessPolicy' + (Format-Params $policyParams))
        try {
            $policy = New-ApplicationAccessPolicy @policyParams -ErrorAction Stop
            break
        }
        catch {
            $reason = Get-AclErrorText $_
            if ($GroupMode -ne 'New') { throw $reason }
            if ($attempt -ge 4) {
                throw "Le groupe « $GroupName » a été créé, mais la politique n'a pas pu l'être : $reason Réessayez dans quelques minutes en choisissant « Utiliser un groupe existant »."
            }
            Write-Warning "Le nouveau groupe n'est peut-être pas encore répliqué ($reason). Nouvel essai dans $RetryDelaySeconds s…"
            Start-Sleep -Seconds $RetryDelaySeconds
        }
    }
    [pscustomobject]@{ Identity = [string]$policy.Identity; AppId = [string]$policy.AppId; ScopeName = [string]$policy.ScopeName }
}

function Remove-AclPolicy {
    param([string]$Identity)
    Write-Cmd ('Remove-ApplicationAccessPolicy -Identity ' + (Format-Arg $Identity) + ' -Confirm:$false')
    Remove-ApplicationAccessPolicy -Identity $Identity -Confirm:$false -ErrorAction Stop
    $true
}
'@
#endregion

#region ---------- Mode démo : remplace les cmdlets Exchange par des données fictives ----------
$DemoScript = @'
$global:AclDemo = $true

function Wait-Demo { param([int]$Min = 250, [int]$Max = 700) Start-Sleep -Milliseconds (Get-Random -Minimum $Min -Maximum $Max) }

function Stop-Demo {
    param([string]$Type, [string]$Message)
    throw ('Ex{0:X6}|Microsoft.Exchange.Configuration.Tasks.{1}|{2}' -f (Get-Random -Maximum 0xFFFFFF), $Type, $Message)
}

function New-DemoMailbox {
    param([string]$Name, [string]$Smtp, [string]$Type)
    [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Alias = ($Smtp -split '@')[0]; PrimarySmtpAddress = $Smtp
        RecipientTypeDetails = $Type; Guid = [guid]::NewGuid().ToString(); IsValidSecurityPrincipal = ($Type -eq 'UserMailbox'); IsGroup = $false
    }
}

function New-DemoGroup {
    param([string]$Name, [string]$Alias, [string]$Smtp, [string[]]$Members = @())
    $list = New-Object System.Collections.ArrayList
    foreach ($m in $Members) { [void]$list.Add($m) }
    [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Alias = $Alias; PrimarySmtpAddress = $Smtp; Guid = [guid]::NewGuid().ToString()
        RecipientTypeDetails = 'MailUniversalSecurityGroup'; IsValidSecurityPrincipal = $true; IsGroup = $true
        Members = $list; Hidden = $true
    }
}

function New-DemoPolicy {
    param([string]$AppId, $Group, [string]$AccessRight, [string]$Description)
    [pscustomobject]@{
        Identity = "a1b2c3d4-0000-4000-8000-00000000demo\${AppId}:S-1-5-21-0-0-0-$(Get-Random -Maximum 99999);$($Group.Guid)"
        AppId = $AppId; ScopeName = $Group.Name; ScopeIdentity = $Group.Name
        ScopeIdentityRaw = "S-1-5-21-0-0-0-$(Get-Random -Maximum 99999);$($Group.Guid)"
        Description = $Description; AccessRight = $AccessRight; IsValid = $true
    }
}

$global:DemoStore = @{ Connected = $false; Upn = $null }
$DemoStore.Domains = @(
    [pscustomobject]@{ DomainName = 'contoso-demo.onmicrosoft.com'; Default = $false; InitialDomain = $true },
    [pscustomobject]@{ DomainName = 'contoso.fr'; Default = $true; InitialDomain = $false },
    [pscustomobject]@{ DomainName = 'fabrikam-hotels.com'; Default = $false; InitialDomain = $false }
)
$DemoStore.Mailboxes = New-Object System.Collections.ArrayList
@(
    @('Accueil Contoso', 'accueil@contoso.fr', 'SharedMailbox'),
    @('Contact Contoso', 'contact@contoso.fr', 'SharedMailbox'),
    @('Comptabilité', 'compta@contoso.fr', 'SharedMailbox'),
    @('Support client', 'support@contoso.fr', 'SharedMailbox'),
    @('Ressources humaines', 'rh@contoso.fr', 'SharedMailbox'),
    @('Réservations Fabrikam', 'reservations@fabrikam-hotels.com', 'SharedMailbox'),
    @('Contact Fabrikam', 'contact@fabrikam-hotels.com', 'SharedMailbox'),
    @('Alice Martin', 'alice.martin@contoso.fr', 'UserMailbox'),
    @('Bruno Leroy', 'bruno.leroy@contoso.fr', 'UserMailbox'),
    @('Chloé Dubois', 'chloe.dubois@contoso.fr', 'UserMailbox'),
    @('Direction', 'direction@contoso.fr', 'UserMailbox'),
    @('Salle Atlas', 'salle.atlas@contoso.fr', 'RoomMailbox'),
    @('Vidéoprojecteur 1', 'projecteur1@contoso.fr', 'EquipmentMailbox')
) | ForEach-Object { [void]$DemoStore.Mailboxes.Add((New-DemoMailbox $_[0] $_[1] $_[2])) }

$DemoStore.Groups = New-Object System.Collections.ArrayList
$gAgent = New-DemoGroup 'ACL_AgentIA_BoitesPartagees' 'ACLAgentIABoitesPartagees' 'ACLAgentIABoitesPartagees@contoso-demo.onmicrosoft.com' @('contact@contoso.fr', 'reservations@fabrikam-hotels.com', 'support@contoso.fr')
$gBackup = New-DemoGroup 'ACL_Sauvegarde_Exclusions' 'ACLSauvegardeExclusions' 'ACLSauvegardeExclusions@contoso-demo.onmicrosoft.com' @('direction@contoso.fr', 'rh@contoso.fr')
$gArchive = New-DemoGroup 'ACL_Archivage' 'ACLArchivage' 'ACLArchivage@contoso-demo.onmicrosoft.com'
[void]$DemoStore.Groups.Add($gAgent); [void]$DemoStore.Groups.Add($gBackup); [void]$DemoStore.Groups.Add($gArchive)

$DemoStore.Policies = New-Object System.Collections.ArrayList
[void]$DemoStore.Policies.Add((New-DemoPolicy '3f2a9c1e-7b44-4d0a-9e61-2c8d5f0b7a13' $gAgent 'RestrictAccess' 'Agent IA – Boîtes partagées'))
[void]$DemoStore.Policies.Add((New-DemoPolicy '8b1d6e02-55c3-4f9a-b2e7-91a4c3d0f6e8' $gBackup 'DenyAccess' 'Outil de sauvegarde'))

function Find-DemoRecipient {
    param([string]$Id)
    @($DemoStore.Mailboxes) + @($DemoStore.Groups) | Where-Object {
        $_.PrimarySmtpAddress -eq $Id -or $_.Name -eq $Id -or $_.DisplayName -eq $Id -or $_.Alias -eq $Id -or $_.Guid -eq $Id
    } | Select-Object -First 1
}
function Find-DemoGroup {
    param([string]$Id)
    $r = Find-DemoRecipient $Id
    if (-not $r -or -not $r.IsGroup) { Stop-Demo 'ManagementObjectNotFoundException' "L'opération n'a pas pu être effectuée car l'objet « $Id » est introuvable." }
    $r
}
function Assert-DemoConnected {
    if (-not $DemoStore.Connected) { throw "Le terme « Get-ApplicationAccessPolicy » n'est pas reconnu comme nom d'applet de commande." }
}

function Get-AclEnvironment {
    Start-Sleep -Milliseconds 500
    [pscustomobject]@{ ModuleInstalled = $true; ModuleVersion = 'démo'; CanDisableWam = $true; CanUseDevice = $true; PSVersion = $PSVersionTable.PSVersion.ToString(); PSEdition = [string]$PSVersionTable.PSEdition }
}
function Install-AclModule { Get-AclEnvironment }

function Connect-ExchangeOnline {
    [CmdletBinding()] param([string]$UserPrincipalName, [switch]$ShowBanner, [switch]$DisableWAM, [switch]$Device)
    if ($Device) { Write-Host 'Démo : ouvrez https://microsoft.com/devicelogin et saisissez le code ABCD-EFGH.' }
    Start-Sleep -Milliseconds 1200
    $DemoStore.Connected = $true
    $DemoStore.Upn = if ($UserPrincipalName) { $UserPrincipalName } else { 'admin@contoso-demo.onmicrosoft.com' }
}
function Disconnect-ExchangeOnline { [CmdletBinding(SupportsShouldProcess = $true)] param() Wait-Demo; $DemoStore.Connected = $false }
function Get-ConnectionInformation { [pscustomobject]@{ State = 'Connected'; UserPrincipalName = $DemoStore.Upn; TenantID = '00000000-0000-0000-0000-000000000000' } }
function Get-AcceptedDomain { [CmdletBinding()] param() Assert-DemoConnected; Wait-Demo; $DemoStore.Domains }

function Get-ApplicationAccessPolicy {
    [CmdletBinding()] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo 400 900
    # Reproduit le comportement réel d'Exchange quand le tenant n'a aucune politique.
    if (-not $DemoStore.Policies.Count) {
        Stop-Demo 'ManagementObjectNotFoundException' "Impossible d'effectuer l'opération, car l'objet 'OU=contoso-demo.onmicrosoft.com,OU=Microsoft Exchange Hosted Organizations,DC=DEMO,DC=PROD,DC=OUTLOOK,DC=COM\*' est introuvable sur 'DEMO01DC001.PROD.OUTLOOK.COM'."
    }
    @($DemoStore.Policies)
}
function New-ApplicationAccessPolicy {
    [CmdletBinding()] param([string]$AppId, [string]$PolicyScopeGroupId, [string]$AccessRight, [string]$Description)
    Assert-DemoConnected; Wait-Demo
    $g = Find-DemoGroup $PolicyScopeGroupId
    if (@($DemoStore.Policies | Where-Object { $_.AppId -eq $AppId -and $_.ScopeName -eq $g.Name }).Count) {
        Stop-Demo 'ADObjectAlreadyExistsException' "Une politique existe déjà pour l'application $AppId et le groupe $($g.Name)."
    }
    $p = New-DemoPolicy $AppId $g $AccessRight $Description
    [void]$DemoStore.Policies.Add($p)
    $p
}
function Remove-ApplicationAccessPolicy {
    [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $keep = @($DemoStore.Policies | Where-Object { $_.Identity -ne $Identity })
    if ($keep.Count -eq $DemoStore.Policies.Count) { Stop-Demo 'ManagementObjectNotFoundException' "La politique « $Identity » est introuvable." }
    $DemoStore.Policies = New-Object System.Collections.ArrayList
    foreach ($p in $keep) { [void]$DemoStore.Policies.Add($p) }
}
function Test-ApplicationAccessPolicy {
    [CmdletBinding()] param([string]$Identity, [string]$AppId)
    Assert-DemoConnected; Wait-Demo 120 300
    $mbx = $DemoStore.Mailboxes | Where-Object { $_.PrimarySmtpAddress -eq $Identity -or $_.Name -eq $Identity -or $_.Alias -eq $Identity } | Select-Object -First 1
    if (-not $mbx) { Stop-Demo 'ManagementObjectNotFoundException' "La boîte aux lettres « $Identity » est introuvable." }
    $policies = @($DemoStore.Policies | Where-Object { $_.AppId -eq $AppId })
    $granted = $true
    $restrict = @($policies | Where-Object { $_.AccessRight -eq 'RestrictAccess' })
    if ($restrict.Count) {
        $granted = [bool](@($restrict | Where-Object { (Find-DemoGroup $_.ScopeName).Members -contains $mbx.PrimarySmtpAddress }).Count)
    }
    foreach ($p in @($policies | Where-Object { $_.AccessRight -eq 'DenyAccess' })) {
        if ((Find-DemoGroup $p.ScopeName).Members -contains $mbx.PrimarySmtpAddress) { $granted = $false }
    }
    [pscustomobject]@{ AppId = $AppId; Mailbox = $mbx.Guid; AccessCheckResult = $(if ($granted) { 'Accordé' } else { 'Refusé' }) }
}

function Get-DistributionGroup {
    [CmdletBinding()] param([string]$Identity, [string[]]$RecipientTypeDetails, $ResultSize)
    Assert-DemoConnected; Wait-Demo
    if ($Identity) { return (Find-DemoGroup $Identity) }
    @($DemoStore.Groups | Where-Object { -not $RecipientTypeDetails -or $RecipientTypeDetails -contains $_.RecipientTypeDetails })
}
function New-DistributionGroup {
    [CmdletBinding()] param([string]$Name, [string]$Alias, [string]$Type, [string]$PrimarySmtpAddress)
    Assert-DemoConnected; Wait-Demo 500 900
    if (Find-DemoRecipient $Name) { Stop-Demo 'ADObjectAlreadyExistsException' "Le nom « $Name » est déjà utilisé par un autre objet." }
    if (Find-DemoRecipient $PrimarySmtpAddress) { Stop-Demo 'ProxyAddressExistsException' "L'adresse « $PrimarySmtpAddress » est déjà utilisée." }
    $g = New-DemoGroup $Name $Alias $PrimarySmtpAddress
    $g.Hidden = $false
    [void]$DemoStore.Groups.Add($g)
    $g
}
function Set-DistributionGroup {
    [CmdletBinding()] param([string]$Identity, [bool]$HiddenFromAddressListsEnabled)
    Assert-DemoConnected; Wait-Demo
    (Find-DemoGroup $Identity).Hidden = $HiddenFromAddressListsEnabled
}
function Get-DistributionGroupMember {
    [CmdletBinding()] param([string]$Identity, $ResultSize)
    Assert-DemoConnected; Wait-Demo 400 900
    $g = Find-DemoGroup $Identity
    foreach ($smtp in $g.Members) { $DemoStore.Mailboxes | Where-Object { $_.PrimarySmtpAddress -eq $smtp } | Select-Object -First 1 }
}
function Add-DistributionGroupMember {
    [CmdletBinding()] param([string]$Identity, [string]$Member, [switch]$BypassSecurityGroupManagerCheck)
    Assert-DemoConnected; Wait-Demo 200 450
    $g = Find-DemoGroup $Identity
    $m = Find-DemoRecipient $Member
    if (-not $m) { Stop-Demo 'ManagementObjectNotFoundException' "Le destinataire « $Member » est introuvable." }
    if ($g.Members -contains $m.PrimarySmtpAddress) {
        Stop-Demo 'MemberAlreadyExistsException' "Le destinataire « $($m.PrimarySmtpAddress) » est déjà membre du groupe « $($g.Name) »."
    }
    [void]$g.Members.Add($m.PrimarySmtpAddress)
}
function Remove-DistributionGroupMember {
    [CmdletBinding(SupportsShouldProcess = $true)] param([string]$Identity, [string]$Member, [switch]$BypassSecurityGroupManagerCheck)
    Assert-DemoConnected; Wait-Demo 200 450
    $g = Find-DemoGroup $Identity
    $stored = $g.Members | Where-Object { $_ -eq $Member } | Select-Object -First 1
    if (-not $stored) { Stop-Demo 'MemberNotFoundException' "Le destinataire « $Member » n'est pas membre du groupe « $($g.Name) »." }
    $g.Members.Remove($stored)
}
function Get-Mailbox {
    [CmdletBinding()] param([string]$Identity, [string]$Anr, [string[]]$RecipientTypeDetails, $ResultSize)
    Assert-DemoConnected; Wait-Demo 300 800
    $items = @($DemoStore.Mailboxes)
    if ($RecipientTypeDetails) { $items = @($items | Where-Object { $RecipientTypeDetails -contains $_.RecipientTypeDetails }) }
    if ($Anr) { $items = @($items | Where-Object { $_.Name -like "*$Anr*" -or $_.PrimarySmtpAddress -like "*$Anr*" }) }
    if ($ResultSize -and "$ResultSize" -ne 'Unlimited') { $items = @($items | Select-Object -First ([int]$ResultSize)) }
    $items
}
function Get-Recipient {
    [CmdletBinding()] param([string]$Identity)
    Assert-DemoConnected; Wait-Demo
    $r = Find-DemoRecipient $Identity
    if (-not $r) { Stop-Demo 'ManagementObjectNotFoundException' "Le destinataire « $Identity » est introuvable." }
    $r
}
'@
#endregion

#region ---------- Interface (XAML) ----------
[xml]$Xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Accès des applications aux boîtes aux lettres"
        Width="1360" Height="840" MinWidth="1060" MinHeight="660"
        WindowStartupLocation="CenterScreen" Background="#F4F6F8"
        FontFamily="Segoe UI" FontSize="13" Foreground="#1F2A37"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <FontFamily x:Key="Mono">Cascadia Mono, Consolas, Courier New</FontFamily>
    <FontFamily x:Key="Icons">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>

    <Style x:Key="FocusRing">
      <Setter Property="Control.Template">
        <Setter.Value>
          <ControlTemplate>
            <Rectangle Margin="-3" Stroke="#0E6B6B" StrokeThickness="2" RadiusX="5" RadiusY="5" SnapsToDevicePixels="True"/>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Boutons : secondaire (Btn), principal, discret, destructif discret, destructif plein -->
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Height" Value="32"/>
      <Setter Property="MinWidth" Value="32"/>
      <Setter Property="Padding" Value="14,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#1F2A37"/>
      <Setter Property="BorderBrush" Value="#B8C0CA"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" RecognizesAccessKey="False"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsEnabled" Value="False">
                <Setter TargetName="Bd" Property="Opacity" Value="0.45"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#EEF1F4"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#E1E6EB"/></Trigger>
        <Trigger Property="IsEnabled" Value="False"><Setter Property="Cursor" Value="Arrow"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="PrimaryBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#0E6B6B"/>
      <Setter Property="BorderBrush" Value="#0E6B6B"/>
      <Setter Property="Foreground" Value="#FFFFFF"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#0B5858"/><Setter Property="BorderBrush" Value="#0B5858"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#094848"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="GhostBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="Transparent"/>
      <Setter Property="Padding" Value="10,0"/>
    </Style>
    <Style x:Key="DangerGhostBtn" TargetType="Button" BasedOn="{StaticResource GhostBtn}">
      <Setter Property="Foreground" Value="#B42318"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#FDECEA"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="DangerBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#B42318"/>
      <Setter Property="BorderBrush" Value="#B42318"/>
      <Setter Property="Foreground" Value="#FFFFFF"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#962016"/><Setter Property="BorderBrush" Value="#962016"/></Trigger>
        <Trigger Property="IsPressed" Value="True"><Setter Property="Background" Value="#7E1B12"/></Trigger>
      </Style.Triggers>
    </Style>

    <!-- Champ texte : le texte d'aide (placeholder) vient de AutomationProperties.HelpText -->
    <Style x:Key="Field" TargetType="TextBox">
      <Setter Property="Height" Value="32"/>
      <Setter Property="Padding" Value="8,0"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#1F2A37"/>
      <Setter Property="BorderBrush" Value="#B8C0CA"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Grid>
              <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                      BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="4" SnapsToDevicePixels="True">
                <Grid>
                  <TextBlock x:Name="Ph" Text="{Binding Path=(AutomationProperties.HelpText), RelativeSource={RelativeSource TemplatedParent}}"
                             Foreground="#8A95A3" Margin="{TemplateBinding Padding}" Padding="2,0,0,0" VerticalAlignment="Center"
                             Visibility="Collapsed" IsHitTestVisible="False"/>
                  <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"
                                Focusable="False" HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"/>
                </Grid>
              </Border>
              <Border x:Name="Ring" BorderBrush="#0E6B6B" BorderThickness="2" CornerRadius="4" Visibility="Collapsed" IsHitTestVisible="False"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="Text" Value=""><Setter TargetName="Ph" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="BorderBrush" Value="#8A95A3"/></Trigger>
              <Trigger Property="Tag" Value="error"><Setter TargetName="Bd" Property="BorderBrush" Value="#B42318"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Ring" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.55"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Contrôle segmenté (2 à 3 options) -->
    <Style x:Key="Segment" TargetType="RadioButton">
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Foreground" Value="#1F2A37"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="Bd" Background="#FFFFFF" BorderBrush="#B8C0CA" BorderThickness="1" Height="30" Padding="12,0" Margin="0,0,-1,0">
              <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#EEF1F4"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#E3F0EF"/>
                <Setter TargetName="Bd" Property="BorderBrush" Value="#0E6B6B"/>
                <Setter Property="Foreground" Value="#0E6B6B"/>
                <Setter Property="FontWeight" Value="SemiBold"/>
                <Setter Property="Panel.ZIndex" Value="1"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- Choix exclusif avec explication : Tag = titre, Content = description -->
    <Style x:Key="ChoiceRadio" TargetType="RadioButton">
      <Setter Property="FocusVisualStyle" Value="{StaticResource FocusRing}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Margin" Value="0,0,0,6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="Bd" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Padding="10,8">
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="24"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <Grid Width="14" Height="14" VerticalAlignment="Top" HorizontalAlignment="Left" Margin="0,2,0,0">
                  <Ellipse x:Name="Ring" Stroke="#8A95A3" StrokeThickness="1.5" Fill="#FFFFFF"/>
                  <Ellipse x:Name="Dot" Width="6" Height="6" Fill="#0E6B6B" Visibility="Collapsed"/>
                </Grid>
                <StackPanel Grid.Column="1">
                  <TextBlock Text="{Binding Tag, RelativeSource={RelativeSource TemplatedParent}}" FontWeight="SemiBold" TextWrapping="Wrap"/>
                  <ContentPresenter Margin="0,2,0,0" TextElement.Foreground="#5A6573">
                    <ContentPresenter.Resources>
                      <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="FontSize" Value="12"/></Style>
                    </ContentPresenter.Resources>
                  </ContentPresenter>
                </StackPanel>
              </Grid>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="BorderBrush" Value="#8A95A3"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="Bd" Property="BorderBrush" Value="#0E6B6B"/>
                <Setter TargetName="Bd" Property="Background" Value="#F1F8F7"/>
                <Setter TargetName="Ring" Property="Stroke" Value="#0E6B6B"/>
                <Setter TargetName="Dot" Property="Visibility" Value="Visible"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="PolicyItem" TargetType="ListBoxItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Grid>
              <Border x:Name="Bd" Background="Transparent" BorderBrush="Transparent" BorderThickness="3,0,0,0" Padding="13,10,16,10">
                <ContentPresenter/>
              </Border>
              <Border x:Name="Kf" BorderBrush="#0E6B6B" BorderThickness="2" Visibility="Collapsed" IsHitTestVisible="False"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#F4F6F8"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Bd" Property="Background" Value="#E3F0EF"/>
                <Setter TargetName="Bd" Property="BorderBrush" Value="#0E6B6B"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Kf" Property="Visibility" Value="Visible"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="PickItem" TargetType="ListBoxItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Grid>
              <Border x:Name="Bd" Background="Transparent" BorderBrush="#EDF0F3" BorderThickness="0,0,0,1" Padding="10,7">
                <ContentPresenter/>
              </Border>
              <Border x:Name="Kf" BorderBrush="#0E6B6B" BorderThickness="2" Visibility="Collapsed" IsHitTestVisible="False"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Background" Value="#F4F6F8"/></Trigger>
              <Trigger Property="IsSelected" Value="True"><Setter TargetName="Bd" Property="Background" Value="#E3F0EF"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Kf" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.6"/><Setter Property="Cursor" Value="Arrow"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <DataTrigger Binding="{Binding IsMember}" Value="True"><Setter Property="IsEnabled" Value="False"/></DataTrigger>
      </Style.Triggers>
    </Style>

    <Style x:Key="GridHeader" TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#5A6573"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Height" Value="34"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="BorderBrush" Value="#D9DEE4"/>
      <Setter Property="BorderThickness" Value="0,0,0,1"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Cursor" Value="Hand"/>
    </Style>
    <Style x:Key="GridCell" TargetType="DataGridCell">
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True">
          <Setter Property="Background" Value="#E3F0EF"/>
          <Setter Property="Foreground" Value="#1F2A37"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="GridRow" TargetType="DataGridRow">
      <Setter Property="Background" Value="#FFFFFF"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#F4F6F8"/></Trigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>

  <Grid Background="#F4F6F8">
    <Grid.RowDefinitions>
      <RowDefinition Height="52"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="34"/>
    </Grid.RowDefinitions>

    <!-- En-tête -->
    <Border Grid.Row="0" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,0,0,1">
      <DockPanel Margin="20,0,12,0">
        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center" Margin="16,0,0,0">
          <Ellipse x:Name="ConnDot" Width="8" Height="8" Fill="#B8C0CA" VerticalAlignment="Center" Margin="0,0,8,0"/>
          <TextBlock x:Name="ConnText" Text="Non connecté" Foreground="#5A6573" VerticalAlignment="Center"/>
          <TextBlock x:Name="TenantText" FontFamily="{StaticResource Mono}" FontSize="12" Foreground="#5A6573" Margin="10,0,0,0" VerticalAlignment="Center"/>
          <Button x:Name="DisconnectBtn" Style="{StaticResource GhostBtn}" Content="Se déconnecter" FontWeight="Normal" Margin="10,0,0,0" Visibility="Collapsed"/>
        </StackPanel>
        <TextBlock DockPanel.Dock="Left" Text="Accès des applications aux boîtes aux lettres" FontSize="15" FontWeight="SemiBold" VerticalAlignment="Center"/>
        <Border x:Name="DemoBadge" DockPanel.Dock="Left" Visibility="Collapsed" Background="#FFF3D6" CornerRadius="3" Padding="6,2" Margin="12,0,0,0" VerticalAlignment="Center">
          <TextBlock Text="MODE DÉMO · données fictives" Foreground="#8A5300" FontSize="11" FontWeight="SemiBold"/>
        </Border>
        <TextBlock Text="Exchange Online · Application Access Policies" Foreground="#5A6573" Margin="12,1,0,0" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>

    <!-- Vue : connexion -->
    <Grid x:Name="ConnectView" Grid.Row="1">
      <ScrollViewer VerticalScrollBarVisibility="Auto">
        <Border Width="480" VerticalAlignment="Center" HorizontalAlignment="Center" Margin="0,24" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="6" Padding="28,26">
          <StackPanel>
            <TextBlock Text="Connexion à Exchange Online" FontSize="22" FontWeight="SemiBold"/>
            <TextBlock Text="Utilisez un compte disposant du rôle Exchange Administrator (ou Organization Management)." Foreground="#5A6573" TextWrapping="Wrap" Margin="0,6,0,0"/>

            <Border x:Name="ModulePanel" Visibility="Collapsed" Margin="0,20,0,0" Background="#FFF3D6" CornerRadius="4" Padding="14,12">
              <StackPanel>
                <TextBlock Text="Le module ExchangeOnlineManagement n'est pas installé" FontWeight="SemiBold" Foreground="#8A5300" TextWrapping="Wrap"/>
                <TextBlock TextWrapping="Wrap" Margin="0,4,0,0" Text="Il est nécessaire pour se connecter. Il sera installé pour votre compte Windows uniquement, depuis PowerShell Gallery (1 à 2 minutes)."/>
                <TextBlock x:Name="ModuleError" Visibility="Collapsed" TextWrapping="Wrap" Margin="0,8,0,0" Foreground="#B42318"/>
                <Button x:Name="InstallBtn" Style="{StaticResource PrimaryBtn}" Content="Installer le module" HorizontalAlignment="Left" Margin="0,12,0,0"/>
              </StackPanel>
            </Border>

            <StackPanel x:Name="ConnectForm" Margin="0,22,0,0">
              <TextBlock Text="Compte administrateur (facultatif)" FontWeight="SemiBold"/>
              <TextBox x:Name="UpnBox" Style="{StaticResource Field}" Margin="0,6,0,0" AutomationProperties.HelpText="admin@votre-tenant.onmicrosoft.com"/>
              <TextBlock x:Name="UpnError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock Text="Préremplit l'identifiant dans la fenêtre de connexion Microsoft." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

              <TextBlock Text="Méthode de connexion" FontWeight="SemiBold" Margin="0,18,0,6"/>
              <RadioButton x:Name="AuthDefault" GroupName="Auth" IsChecked="True" Style="{StaticResource ChoiceRadio}"
                           Tag="Fenêtre de connexion Windows (recommandé)" Content="Comportement par défaut de Connect-ExchangeOnline."/>
              <RadioButton x:Name="AuthBrowser" GroupName="Auth" Style="{StaticResource ChoiceRadio}"
                           Tag="Navigateur web" Content="Si la fenêtre Windows ne s'ouvre pas ou échoue (-DisableWAM)."/>
              <RadioButton x:Name="AuthDevice" GroupName="Auth" Style="{StaticResource ChoiceRadio}" Visibility="Collapsed"
                           Tag="Code d'appareil" Content="Connexion depuis un autre appareil ; le code s'affiche dans le journal (-Device)."/>

              <Border x:Name="ConnectError" Visibility="Collapsed" Background="#FDECEA" CornerRadius="4" Padding="12,10" Margin="0,14,0,0">
                <TextBlock x:Name="ConnectErrorText" TextWrapping="Wrap" Foreground="#B42318"/>
              </Border>
              <TextBlock x:Name="ConnectHint" Visibility="Collapsed" TextWrapping="Wrap" Foreground="#5A6573" Margin="0,14,0,0"/>
              <Button x:Name="ConnectBtn" Style="{StaticResource PrimaryBtn}" Content="Se connecter" HorizontalAlignment="Right" MinWidth="160" Height="36" Margin="0,18,0,0"/>
            </StackPanel>
            <TextBlock x:Name="EnvText" FontSize="11" Foreground="#5A6573" Margin="0,18,0,0" TextWrapping="Wrap"/>
          </StackPanel>
        </Border>
      </ScrollViewer>
    </Grid>

    <!-- Vue : principale -->
    <Grid x:Name="MainView" Grid.Row="1" Visibility="Collapsed">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="320"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>

      <!-- Liste des politiques -->
      <Border Grid.Column="0" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,0,1,0">
        <DockPanel>
          <StackPanel DockPanel.Dock="Top" Margin="16,18,12,10">
            <Grid>
              <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                <TextBlock Text="Applications" FontSize="15" FontWeight="SemiBold"/>
                <TextBlock x:Name="PolicyCount" Foreground="#5A6573" Margin="8,0,0,1" VerticalAlignment="Bottom"/>
              </StackPanel>
              <Button x:Name="RefreshBtn" Style="{StaticResource GhostBtn}" HorizontalAlignment="Right" Height="28" Padding="8,0" ToolTip="Recharger les politiques d'accès (F5)">
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#xE72C;" FontFamily="{StaticResource Icons}" FontSize="12" VerticalAlignment="Center"/>
                  <TextBlock Text="Actualiser" Margin="6,0,0,0" FontWeight="Normal"/>
                </StackPanel>
              </Button>
            </Grid>
            <TextBlock Text="Une ligne par politique d'accès : application Entra + groupe de portée." Foreground="#5A6573" FontSize="12" TextWrapping="Wrap" Margin="0,4,4,0"/>
            <Button x:Name="NewPolicyBtn" Style="{StaticResource Btn}" Content="Nouvelle politique…" HorizontalAlignment="Stretch" Margin="0,12,4,0"/>
          </StackPanel>
          <Grid>
            <ListBox x:Name="PolicyList" BorderThickness="0" Background="Transparent" Padding="0,2"
                     ScrollViewer.HorizontalScrollBarVisibility="Disabled" ItemContainerStyle="{StaticResource PolicyItem}">
              <ListBox.ItemTemplate>
                <DataTemplate>
                  <StackPanel>
                    <TextBlock Text="{Binding Title}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                    <TextBlock Text="{Binding AppId}" FontFamily="{StaticResource Mono}" FontSize="11" Foreground="#5A6573" Margin="0,2,0,0"/>
                    <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
                      <Border CornerRadius="3" Padding="5,1" Background="{Binding BadgeBg}">
                        <TextBlock Text="{Binding AccessLabel}" FontSize="11" FontWeight="SemiBold" Foreground="{Binding BadgeFg}"/>
                      </Border>
                      <TextBlock Text="{Binding ScopeName}" FontSize="11" Foreground="#5A6573" Margin="6,0,0,0" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" MaxWidth="170"/>
                    </StackPanel>
                    <TextBlock Text="{Binding WarnText}" FontSize="11" Foreground="#B42318" Margin="0,4,0,0">
                      <TextBlock.Style>
                        <Style TargetType="TextBlock">
                          <Style.Triggers>
                            <DataTrigger Binding="{Binding WarnText}" Value=""><Setter Property="Visibility" Value="Collapsed"/></DataTrigger>
                          </Style.Triggers>
                        </Style>
                      </TextBlock.Style>
                    </TextBlock>
                  </StackPanel>
                </DataTemplate>
              </ListBox.ItemTemplate>
            </ListBox>
            <StackPanel x:Name="PolicySkeleton" Visibility="Collapsed" Margin="16,8,16,0">
              <StackPanel Margin="0,4,0,18">
                <Border Height="12" Width="180" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left"/>
                <Border Height="9" Width="250" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
                <Border Height="15" Width="130" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
              </StackPanel>
              <StackPanel Margin="0,4,0,18">
                <Border Height="12" Width="150" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left"/>
                <Border Height="9" Width="250" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
                <Border Height="15" Width="110" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
              </StackPanel>
              <StackPanel Margin="0,4,0,18">
                <Border Height="12" Width="200" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left"/>
                <Border Height="9" Width="250" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
                <Border Height="15" Width="140" Background="#E6EAEE" CornerRadius="3" HorizontalAlignment="Left" Margin="0,8,0,0"/>
              </StackPanel>
            </StackPanel>
            <StackPanel x:Name="PolicyEmpty" Visibility="Collapsed" Margin="16,12,16,0">
              <TextBlock Text="Aucune politique d'accès dans ce tenant" FontWeight="SemiBold" TextWrapping="Wrap"/>
              <TextBlock TextWrapping="Wrap" Foreground="#5A6573" Margin="0,4,0,0" Text="Sans politique, une application disposant de permissions Mail.* « Application » peut accéder à toutes les boîtes aux lettres du tenant."/>
              <Button x:Name="EmptyCreateBtn" Style="{StaticResource PrimaryBtn}" Content="Créer une politique" HorizontalAlignment="Left" Margin="0,12,0,0"/>
            </StackPanel>
            <StackPanel x:Name="PolicyError" Visibility="Collapsed" Margin="16,12,16,0">
              <TextBlock Text="Impossible de charger les politiques" FontWeight="SemiBold" Foreground="#B42318" TextWrapping="Wrap"/>
              <TextBlock x:Name="PolicyErrorText" TextWrapping="Wrap" Margin="0,4,0,0"/>
              <Button x:Name="PolicyRetryBtn" Style="{StaticResource Btn}" Content="Réessayer" HorizontalAlignment="Left" Margin="0,12,0,0"/>
            </StackPanel>
          </Grid>
        </DockPanel>
      </Border>

      <!-- Panneau de droite -->
      <Grid Grid.Column="1">
        <StackPanel x:Name="NoSelection" VerticalAlignment="Center" HorizontalAlignment="Center" MaxWidth="440">
          <TextBlock x:Name="NoSelTitle" FontSize="15" FontWeight="SemiBold" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap"/>
          <TextBlock x:Name="NoSelText" TextWrapping="Wrap" TextAlignment="Center" Foreground="#5A6573" Margin="0,6,0,0"/>
        </StackPanel>

        <!-- Détail d'une politique -->
        <DockPanel x:Name="DetailView" Visibility="Collapsed" Margin="28,22,28,18">
          <Grid DockPanel.Dock="Top">
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <StackPanel>
              <TextBlock x:Name="DetailTitle" FontSize="22" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
              <DockPanel Margin="0,8,0,0">
                <Border x:Name="AccessBadge" CornerRadius="3" Padding="6,2" VerticalAlignment="Center">
                  <TextBlock x:Name="AccessBadgeText" FontSize="11" FontWeight="SemiBold"/>
                </Border>
                <TextBlock x:Name="AccessSentence" Margin="10,0,0,0" VerticalAlignment="Center" TextWrapping="Wrap"/>
              </DockPanel>
              <Grid Margin="0,12,0,0">
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="130"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <Grid.RowDefinitions>
                  <RowDefinition Height="28"/>
                  <RowDefinition Height="26"/>
                </Grid.RowDefinitions>
                <TextBlock Text="ID d'application" Foreground="#5A6573" VerticalAlignment="Center"/>
                <StackPanel Grid.Column="1" Orientation="Horizontal">
                  <TextBlock x:Name="DetailAppId" FontFamily="{StaticResource Mono}" FontSize="12" VerticalAlignment="Center"/>
                  <Button x:Name="CopyAppIdBtn" Style="{StaticResource GhostBtn}" Content="Copier" Height="26" Padding="8,0" Margin="6,0,0,0" FontWeight="Normal"/>
                </StackPanel>
                <TextBlock Grid.Row="1" Text="Groupe de portée" Foreground="#5A6573" VerticalAlignment="Center"/>
                <TextBlock Grid.Row="1" Grid.Column="1" x:Name="DetailGroup" FontFamily="{StaticResource Mono}" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
              </Grid>
            </StackPanel>
            <Button Grid.Column="1" x:Name="DeletePolicyBtn" Style="{StaticResource DangerGhostBtn}" Content="Supprimer la politique…" VerticalAlignment="Top" FontWeight="Normal" Margin="16,0,0,0"/>
          </Grid>

          <TextBlock DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#5A6573" FontSize="12" Margin="0,10,0,0"
                     Text="Après une modification, comptez jusqu'à 1 heure avant qu'elle s'applique aux appels Microsoft Graph, même si le test indique déjà le bon résultat."/>

          <StackPanel DockPanel.Dock="Top" Margin="0,22,0,10">
            <StackPanel Orientation="Horizontal">
              <TextBlock x:Name="MembersHeading" FontSize="15" FontWeight="SemiBold"/>
              <TextBlock x:Name="MemberCount" Foreground="#5A6573" Margin="8,0,0,1" VerticalAlignment="Bottom"/>
            </StackPanel>
            <Grid Margin="0,10,0,0">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="*"/>
                <ColumnDefinition Width="Auto"/>
              </Grid.ColumnDefinitions>
              <Grid Width="260" HorizontalAlignment="Left">
                <TextBox x:Name="MemberFilter" Style="{StaticResource Field}" Padding="28,0,8,0"
                         AutomationProperties.Name="Filtrer les boîtes" AutomationProperties.HelpText="Filtrer par nom ou adresse"/>
                <TextBlock Text="&#xE721;" FontFamily="{StaticResource Icons}" FontSize="12" Foreground="#5A6573" Margin="10,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False"/>
              </Grid>
              <StackPanel Grid.Column="1" Orientation="Horizontal">
                <Button x:Name="RemoveBtn" Style="{StaticResource DangerGhostBtn}" Content="Retirer" ToolTipService.ShowOnDisabled="True"/>
                <Button x:Name="TestBtn" Style="{StaticResource Btn}" Content="Tester l'accès" Margin="8,0,0,0" ToolTipService.ShowOnDisabled="True"/>
                <Button x:Name="AddBtn" Style="{StaticResource PrimaryBtn}" Content="Ajouter des boîtes…" Margin="8,0,0,0"/>
              </StackPanel>
            </Grid>
          </StackPanel>

          <StackPanel DockPanel.Dock="Bottom" Margin="0,14,0,0">
            <TextBlock Text="Tester une autre boîte" FontWeight="SemiBold"/>
            <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
              <TextBox x:Name="AdhocBox" Style="{StaticResource Field}" Width="320"
                       AutomationProperties.Name="Adresse à tester" AutomationProperties.HelpText="adresse@domaine.com"/>
              <Button x:Name="AdhocBtn" Style="{StaticResource Btn}" Content="Tester" Margin="8,0,0,0"/>
              <Border x:Name="AdhocPill" Visibility="Collapsed" CornerRadius="3" Padding="8,3" Margin="12,0,0,0" VerticalAlignment="Center">
                <TextBlock x:Name="AdhocPillText" FontWeight="SemiBold" FontSize="12"/>
              </Border>
              <TextBlock x:Name="AdhocNote" Margin="10,0,0,0" VerticalAlignment="Center" Foreground="#5A6573" TextWrapping="Wrap" MaxWidth="420"/>
            </StackPanel>
          </StackPanel>

          <Grid>
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="*"/>
              <ColumnDefinition Width="Auto"/>
            </Grid.ColumnDefinitions>
            <Border BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Background="#FFFFFF">
              <Grid>
                <DataGrid x:Name="MembersGrid" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="Column"
                          GridLinesVisibility="Horizontal" HorizontalGridLinesBrush="#EDF0F3" BorderThickness="0" Background="#FFFFFF"
                          RowHeight="36" SelectionMode="Extended" SelectionUnit="FullRow"
                          CanUserAddRows="False" CanUserDeleteRows="False" CanUserResizeRows="False" CanUserReorderColumns="False"
                          ColumnHeaderStyle="{StaticResource GridHeader}" CellStyle="{StaticResource GridCell}" RowStyle="{StaticResource GridRow}"
                          VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
                  <DataGrid.Columns>
                    <DataGridTemplateColumn Header="Nom" Width="1.2*" SortMemberPath="Name">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate><TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/></DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTemplateColumn Header="Adresse" Width="1.6*" SortMemberPath="PrimarySmtpAddress">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate><TextBlock Text="{Binding PrimarySmtpAddress}" FontFamily="{StaticResource Mono}" FontSize="12" TextTrimming="CharacterEllipsis"/></DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTemplateColumn Header="Type" Width="110" SortMemberPath="TypeLabel">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate><TextBlock Text="{Binding TypeLabel}" Foreground="#5A6573"/></DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                    <DataGridTemplateColumn Header="Test d'accès" Width="120" SortMemberPath="AccessLabel">
                      <DataGridTemplateColumn.CellTemplate>
                        <DataTemplate>
                          <Border x:Name="Pill" CornerRadius="3" Padding="6,1" HorizontalAlignment="Left" Background="Transparent" ToolTip="{Binding AccessTip}">
                            <TextBlock x:Name="PillText" Text="{Binding AccessLabel}" FontSize="12" FontWeight="SemiBold" Foreground="#5A6573"/>
                          </Border>
                          <DataTemplate.Triggers>
                            <DataTrigger Binding="{Binding AccessState}" Value="Granted">
                              <Setter TargetName="Pill" Property="Background" Value="#E7F4EC"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#1C7A3A"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Denied">
                              <Setter TargetName="Pill" Property="Background" Value="#FDECEA"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#B42318"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Error">
                              <Setter TargetName="Pill" Property="Background" Value="#FDECEA"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#B42318"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Unknown">
                              <Setter TargetName="Pill" Property="Background" Value="#FFF3D6"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#8A5300"/>
                            </DataTrigger>
                            <DataTrigger Binding="{Binding AccessState}" Value="Pending">
                              <Setter TargetName="Pill" Property="Background" Value="#E6EAEE"/>
                              <Setter TargetName="PillText" Property="Foreground" Value="#1F2A37"/>
                            </DataTrigger>
                          </DataTemplate.Triggers>
                        </DataTemplate>
                      </DataGridTemplateColumn.CellTemplate>
                    </DataGridTemplateColumn>
                  </DataGrid.Columns>
                </DataGrid>

                <StackPanel x:Name="MembersSkeleton" Visibility="Collapsed" Margin="12,48,12,0">
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,180,24"/>
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,120,24"/>
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,220,24"/>
                  <Border Height="12" Background="#E6EAEE" CornerRadius="3" Margin="0,0,160,24"/>
                </StackPanel>
                <StackPanel x:Name="MembersEmpty" Visibility="Collapsed" VerticalAlignment="Center" HorizontalAlignment="Center" MaxWidth="440" Margin="20">
                  <TextBlock x:Name="MembersEmptyTitle" FontSize="15" FontWeight="SemiBold" TextAlignment="Center" TextWrapping="Wrap"/>
                  <TextBlock x:Name="MembersEmptyText" Foreground="#5A6573" TextAlignment="Center" TextWrapping="Wrap" Margin="0,6,0,0"/>
                  <Button x:Name="MembersEmptyBtn" Style="{StaticResource Btn}" HorizontalAlignment="Center" Margin="0,14,0,0"/>
                </StackPanel>
                <StackPanel x:Name="MembersError" Visibility="Collapsed" VerticalAlignment="Center" HorizontalAlignment="Center" MaxWidth="480" Margin="20">
                  <TextBlock Text="Impossible de charger les boîtes du groupe" FontWeight="SemiBold" Foreground="#B42318" TextAlignment="Center" TextWrapping="Wrap"/>
                  <TextBlock x:Name="MembersErrorText" TextWrapping="Wrap" TextAlignment="Center" Margin="0,6,0,0"/>
                  <Button x:Name="MembersRetryBtn" Style="{StaticResource Btn}" Content="Réessayer" HorizontalAlignment="Center" Margin="0,14,0,0"/>
                </StackPanel>
              </Grid>
            </Border>

            <!-- Panneau d'ajout, à côté de la liste pour garder le contexte visible -->
            <Border x:Name="AddPanel" Grid.Column="1" Visibility="Collapsed" Width="370" Margin="16,0,0,0" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4">
              <DockPanel Margin="16,12,16,16">
                <Grid DockPanel.Dock="Top">
                  <TextBlock Text="Ajouter des boîtes" FontSize="15" FontWeight="SemiBold" VerticalAlignment="Center"/>
                  <Button x:Name="AddCloseBtn" Style="{StaticResource GhostBtn}" Content="Fermer" HorizontalAlignment="Right" Height="28" FontWeight="Normal"/>
                </Grid>
                <TextBlock x:Name="AddSubtitle" DockPanel.Dock="Top" TextWrapping="Wrap" Foreground="#5A6573" FontSize="12" Margin="0,2,0,0"/>
                <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,12,0,0">
                  <RadioButton x:Name="KindShared" GroupName="Kind" Style="{StaticResource Segment}" Content="Partagées" IsChecked="True"/>
                  <RadioButton x:Name="KindUser" GroupName="Kind" Style="{StaticResource Segment}" Content="Utilisateurs"/>
                  <RadioButton x:Name="KindAll" GroupName="Kind" Style="{StaticResource Segment}" Content="Toutes"/>
                </StackPanel>
                <Grid DockPanel.Dock="Top" Margin="0,8,0,0">
                  <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                  </Grid.ColumnDefinitions>
                  <TextBox x:Name="AddSearchBox" Style="{StaticResource Field}"
                           AutomationProperties.Name="Rechercher une boîte" AutomationProperties.HelpText="Nom ou adresse (vide = toutes)"/>
                  <Button x:Name="AddSearchBtn" Grid.Column="1" Style="{StaticResource Btn}" Content="Rechercher" Margin="8,0,0,0"/>
                </Grid>
                <DockPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
                  <Button x:Name="AddConfirmBtn" DockPanel.Dock="Right" Style="{StaticResource PrimaryBtn}" Content="Ajouter" MinWidth="130" ToolTipService.ShowOnDisabled="True"/>
                  <TextBlock x:Name="AddSelText" Foreground="#5A6573" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,0,8,0"/>
                </DockPanel>
                <TextBlock x:Name="AddNote" DockPanel.Dock="Bottom" Visibility="Collapsed" Foreground="#5A6573" FontSize="12" TextWrapping="Wrap" Margin="0,6,0,0"/>
                <Grid Margin="0,10,0,0">
                  <ListBox x:Name="AddResults" SelectionMode="Multiple" BorderBrush="#D9DEE4" BorderThickness="1"
                           ScrollViewer.HorizontalScrollBarVisibility="Disabled" ItemContainerStyle="{StaticResource PickItem}">
                    <ListBox.ItemTemplate>
                      <DataTemplate>
                        <Grid>
                          <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="24"/>
                            <ColumnDefinition Width="*"/>
                          </Grid.ColumnDefinitions>
                          <CheckBox IsHitTestVisible="False" Focusable="False" VerticalAlignment="Top" Margin="0,2,0,0"
                                    IsChecked="{Binding IsSelected, RelativeSource={RelativeSource AncestorType=ListBoxItem}, Mode=OneWay}"/>
                          <StackPanel Grid.Column="1">
                            <TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                            <TextBlock Text="{Binding PrimarySmtpAddress}" FontFamily="{StaticResource Mono}" FontSize="11" Foreground="#5A6573" TextTrimming="CharacterEllipsis"/>
                            <TextBlock FontSize="11" Foreground="#5A6573">
                              <Run Text="{Binding TypeLabel, Mode=OneWay}"/><Run Text="{Binding MemberNote, Mode=OneWay}" Foreground="#1C7A3A"/>
                            </TextBlock>
                          </StackPanel>
                        </Grid>
                      </DataTemplate>
                    </ListBox.ItemTemplate>
                  </ListBox>
                  <StackPanel x:Name="AddLoading" Visibility="Collapsed" Margin="10,12,10,0">
                    <Border Height="11" Background="#E6EAEE" CornerRadius="3" Margin="0,0,90,8"/>
                    <Border Height="9" Background="#E6EAEE" CornerRadius="3" Margin="0,0,40,22"/>
                    <Border Height="11" Background="#E6EAEE" CornerRadius="3" Margin="0,0,120,8"/>
                    <Border Height="9" Background="#E6EAEE" CornerRadius="3" Margin="0,0,60,22"/>
                    <Border Height="11" Background="#E6EAEE" CornerRadius="3" Margin="0,0,70,8"/>
                    <Border Height="9" Background="#E6EAEE" CornerRadius="3" Margin="0,0,30,22"/>
                  </StackPanel>
                  <TextBlock x:Name="AddEmpty" Visibility="Collapsed" TextWrapping="Wrap" Foreground="#5A6573" Margin="10,14,10,0"/>
                  <StackPanel x:Name="AddError" Visibility="Collapsed" Margin="10,14,10,0">
                    <TextBlock x:Name="AddErrorText" TextWrapping="Wrap" Foreground="#B42318"/>
                    <Button x:Name="AddRetryBtn" Style="{StaticResource Btn}" Content="Réessayer" HorizontalAlignment="Left" Margin="0,10,0,0"/>
                  </StackPanel>
                </Grid>
              </DockPanel>
            </Border>
          </Grid>
        </DockPanel>

        <!-- Formulaire : nouvelle politique -->
        <ScrollViewer x:Name="PolicyFormView" Visibility="Collapsed" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
          <StackPanel Margin="28,22,28,28" MaxWidth="680" HorizontalAlignment="Left">
            <TextBlock Text="Nouvelle politique d'accès" FontSize="22" FontWeight="SemiBold"/>
            <TextBlock TextWrapping="Wrap" Foreground="#5A6573" Margin="0,6,0,0"
                       Text="Limite les boîtes aux lettres qu'une application Entra peut lire ou modifier avec ses permissions « Application » (Microsoft Graph, EWS)."/>

            <TextBlock Text="Application" FontSize="15" FontWeight="SemiBold" Margin="0,26,0,0"/>
            <TextBlock Text="ID d'application (client)" FontWeight="SemiBold" Margin="0,12,0,0"/>
            <TextBox x:Name="FAppId" Style="{StaticResource Field}" FontFamily="{StaticResource Mono}" Margin="0,6,0,0" Width="400" HorizontalAlignment="Left"
                     AutomationProperties.HelpText="00000000-0000-0000-0000-000000000000"/>
            <TextBlock x:Name="FAppIdError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
            <TextBlock Text="Entra ID › Inscriptions d'applications › votre application › Vue d'ensemble." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

            <TextBlock Text="Description" FontWeight="SemiBold" Margin="0,14,0,0"/>
            <TextBox x:Name="FDescription" Style="{StaticResource Field}" Margin="0,6,0,0"/>
            <TextBlock Text="Nom affiché dans la liste des applications. Reprend le nom du groupe tant que vous ne le modifiez pas." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>

            <TextBlock Text="Groupe de portée" FontSize="15" FontWeight="SemiBold" Margin="0,28,0,0"/>
            <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
              <RadioButton x:Name="FGroupNew" GroupName="GroupMode" Style="{StaticResource Segment}" Content="Créer un groupe" IsChecked="True"/>
              <RadioButton x:Name="FGroupExisting" GroupName="GroupMode" Style="{StaticResource Segment}" Content="Utiliser un groupe existant"/>
            </StackPanel>

            <StackPanel x:Name="FNewPanel">
              <TextBlock Text="Nom du groupe" FontWeight="SemiBold" Margin="0,14,0,0"/>
              <TextBox x:Name="FGroupName" Style="{StaticResource Field}" Margin="0,6,0,0" AutomationProperties.HelpText="ACL_NomApplication_Usage"/>
              <TextBlock x:Name="FGroupNameError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <Grid Margin="0,14,0,0">
                <Grid.ColumnDefinitions>
                  <ColumnDefinition Width="220"/>
                  <ColumnDefinition Width="16"/>
                  <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <StackPanel>
                  <TextBlock Text="Alias" FontWeight="SemiBold"/>
                  <TextBox x:Name="FAlias" Style="{StaticResource Field}" Margin="0,6,0,0"/>
                </StackPanel>
                <StackPanel Grid.Column="2">
                  <TextBlock Text="Adresse e-mail du groupe" FontWeight="SemiBold"/>
                  <Grid Margin="0,6,0,0">
                    <Grid.ColumnDefinitions>
                      <ColumnDefinition Width="*"/>
                      <ColumnDefinition Width="Auto"/>
                      <ColumnDefinition Width="1.3*"/>
                    </Grid.ColumnDefinitions>
                    <TextBox x:Name="FSmtpLocal" Style="{StaticResource Field}" AutomationProperties.Name="Partie locale de l'adresse"/>
                    <TextBlock Grid.Column="1" Text="@" Margin="6,0" VerticalAlignment="Center" Foreground="#5A6573"/>
                    <ComboBox x:Name="FDomain" Grid.Column="2" Height="32" VerticalContentAlignment="Center" Padding="8,0" AutomationProperties.Name="Domaine"/>
                  </Grid>
                </StackPanel>
              </Grid>
              <TextBlock x:Name="FAliasError" Visibility="Collapsed" Foreground="#B42318" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock Text="Alias et adresse sont déduits du nom ; vous pouvez les modifier." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <CheckBox x:Name="FHide" IsChecked="True" Margin="0,14,0,0" Content="Masquer le groupe du carnet d'adresses (recommandé : il ne sert qu'aux droits)"/>
            </StackPanel>

            <StackPanel x:Name="FExistingPanel" Visibility="Collapsed">
              <TextBlock Text="Groupe de sécurité à extension messagerie" FontWeight="SemiBold" Margin="0,14,0,0"/>
              <ComboBox x:Name="FExisting" Height="32" Margin="0,6,0,0" VerticalContentAlignment="Center" Padding="8,0"
                        DisplayMemberPath="Label" IsTextSearchEnabled="True" TextSearch.TextPath="Name" AutomationProperties.Name="Groupe existant"/>
              <TextBlock x:Name="FExistingStatus" Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
              <TextBlock Text="Seuls ces groupes sont acceptés par Exchange : un groupe Microsoft 365 (GroupMailbox) est refusé car IsValidSecurityPrincipal = False." Foreground="#5A6573" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap"/>
            </StackPanel>

            <TextBlock Text="Type d'accès" FontSize="15" FontWeight="SemiBold" Margin="0,28,0,10"/>
            <RadioButton x:Name="FRestrict" GroupName="Right" IsChecked="True" Style="{StaticResource ChoiceRadio}"
                         Tag="Restreindre l'application à ce groupe (RestrictAccess)" Content="L'application n'accède qu'aux boîtes membres du groupe. C'est le cas habituel."/>
            <RadioButton x:Name="FDeny" GroupName="Right" Style="{StaticResource ChoiceRadio}"
                         Tag="Exclure ce groupe (DenyAccess)" Content="L'application accède à toutes les boîtes du tenant, sauf celles membres du groupe."/>

            <TextBlock Text="Commandes qui seront exécutées" FontWeight="SemiBold" Margin="0,22,0,6"/>
            <Border Background="#F4F6F8" BorderBrush="#D9DEE4" BorderThickness="1" CornerRadius="4" Padding="12,10">
              <TextBlock x:Name="FPreview" FontFamily="{StaticResource Mono}" FontSize="12" TextWrapping="Wrap"/>
            </Border>

            <Border x:Name="FError" Visibility="Collapsed" Background="#FDECEA" CornerRadius="4" Padding="12,10" Margin="0,16,0,0">
              <TextBlock x:Name="FErrorText" TextWrapping="Wrap" Foreground="#B42318"/>
            </Border>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,22,0,0">
              <Button x:Name="FCancelBtn" Style="{StaticResource GhostBtn}" Content="Annuler"/>
              <Button x:Name="FSubmitBtn" Style="{StaticResource PrimaryBtn}" Content="Créer la politique" MinWidth="170" Height="36" Margin="8,0,0,0"/>
            </StackPanel>
          </StackPanel>
        </ScrollViewer>
      </Grid>
    </Grid>

    <!-- Journal des commandes -->
    <Border x:Name="LogPanel" Grid.Row="2" Visibility="Collapsed" Height="190" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,1,0,0">
      <DockPanel>
        <Grid DockPanel.Dock="Top" Margin="16,6,10,2">
          <TextBlock Text="Journal des commandes PowerShell exécutées" FontWeight="SemiBold" VerticalAlignment="Center"/>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
            <Button x:Name="CopyLogBtn" Style="{StaticResource GhostBtn}" Content="Copier" Height="26" FontWeight="Normal"/>
            <Button x:Name="ClearLogBtn" Style="{StaticResource GhostBtn}" Content="Effacer" Height="26" FontWeight="Normal" Margin="4,0,0,0"/>
          </StackPanel>
        </Grid>
        <TextBox x:Name="LogBox" IsReadOnly="True" BorderThickness="0" FontFamily="{StaticResource Mono}" FontSize="12" Padding="12,2,12,8"
                 VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap" Background="#FFFFFF" Foreground="#1F2A37"/>
      </DockPanel>
    </Border>

    <!-- Barre d'état -->
    <Border Grid.Row="3" Background="#FFFFFF" BorderBrush="#D9DEE4" BorderThickness="0,1,0,0">
      <DockPanel Margin="16,0,8,0">
        <Button x:Name="ToggleLogBtn" DockPanel.Dock="Right" Style="{StaticResource GhostBtn}" Height="26" FontWeight="Normal" Content="Journal des commandes (0)"/>
        <Grid x:Name="Spinner" DockPanel.Dock="Left" Width="14" Height="14" Margin="0,0,8,0" Visibility="Collapsed" RenderTransformOrigin="0.5,0.5">
          <Grid.RenderTransform><RotateTransform Angle="0"/></Grid.RenderTransform>
          <Ellipse Stroke="#D9DEE4" StrokeThickness="2"/>
          <Path Stroke="#0E6B6B" StrokeThickness="2" Data="M7,1 A6,6 0 0 1 13,7"/>
          <Grid.Triggers>
            <EventTrigger RoutedEvent="FrameworkElement.Loaded">
              <BeginStoryboard>
                <Storyboard>
                  <DoubleAnimation Storyboard.TargetProperty="(UIElement.RenderTransform).(RotateTransform.Angle)" From="0" To="360" Duration="0:0:0.9" RepeatBehavior="Forever"/>
                </Storyboard>
              </BeginStoryboard>
            </EventTrigger>
          </Grid.Triggers>
        </Grid>
        <TextBlock x:Name="StatusText" Text="Prêt." Foreground="#5A6573" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>

    <!-- Confirmation des actions destructives -->
    <Grid x:Name="Overlay" Grid.RowSpan="4" Visibility="Collapsed" Background="#991F2A37">
      <Border Width="540" VerticalAlignment="Center" HorizontalAlignment="Center" Background="#FFFFFF" CornerRadius="6" Padding="24,22">
        <StackPanel>
          <TextBlock x:Name="ConfirmTitle" FontSize="17" FontWeight="SemiBold" TextWrapping="Wrap"/>
          <TextBlock x:Name="ConfirmBody" TextWrapping="Wrap" Margin="0,10,0,0"/>
          <Border x:Name="ConfirmListBox" Background="#F4F6F8" CornerRadius="4" Padding="12,8" Margin="0,12,0,0">
            <TextBlock x:Name="ConfirmList" FontFamily="{StaticResource Mono}" FontSize="12" TextWrapping="Wrap"/>
          </Border>
          <StackPanel x:Name="ConfirmTypePanel" Margin="0,14,0,0">
            <TextBlock x:Name="ConfirmTypeLabel" FontWeight="SemiBold" TextWrapping="Wrap"/>
            <TextBox x:Name="ConfirmTypeBox" Style="{StaticResource Field}" Margin="0,6,0,0"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,22,0,0">
            <Button x:Name="ConfirmCancelBtn" Style="{StaticResource Btn}" Content="Annuler"/>
            <Button x:Name="ConfirmOkBtn" Style="{StaticResource DangerBtn}" Margin="8,0,0,0" MinWidth="140"/>
          </StackPanel>
        </StackPanel>
      </Border>
    </Grid>
  </Grid>
</Window>
'@
#endregion

#region ---------- Création de la fenêtre ----------
$Window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $Xaml))
$UI = @{}
$xamlNs = New-Object System.Xml.XmlNamespaceManager $Xaml.NameTable
$xamlNs.AddNamespace('x', 'http://schemas.microsoft.com/winfx/2006/xaml')
foreach ($node in $Xaml.SelectNodes('//*[@x:Name]', $xamlNs)) {
    $name = $node.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')
    $element = $Window.FindName($name)
    if ($element) { $UI[$name] = $element }
}

$workArea = [System.Windows.SystemParameters]::WorkArea
$Window.Width = [Math]::Min(1360, $workArea.Width - 40)
$Window.Height = [Math]::Min(840, $workArea.Height - 40)

# Icône de l'appli (déposée à côté du script par l'exe, ou créée par Creer-Exe) ; sinon celle de PowerShell.
$AppIconPath = Join-Path $PSScriptRoot 'app.ico'
if (Test-Path $AppIconPath) {
    try { $Window.Icon = [System.Windows.Media.Imaging.BitmapFrame]::Create([Uri]$AppIconPath) } catch { }
}
if ($LauncherPath -and $script:ShellReady) {
    $Window.Add_SourceInitialized({
            try {
                $hwnd = (New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle
                $relaunch = '"' + $LauncherPath + '"'
                $appId = 'GestionAccesBoites.App'
                $name = 'Accès des applications aux boîtes aux lettres'
                if ($Demo) { $relaunch += ' -Demo'; $appId += '.Demo'; $name += ' (démo)' }
                # Format « chemin,index » obligatoire : un chemin seul donne une icône vierge dans la barre des tâches.
                $iconResource = $LauncherPath + ',0'
                [AclShell]::SetTaskbarIdentity($hwnd, $appId, $relaunch, $name, $iconResource)
            }
            catch { }
        })
}

$App = @{
    Demo             = [bool]$Demo
    Runspace         = $null
    Queue            = New-Object System.Collections.Queue
    Current          = $null
    Env              = $null
    Session          = $null
    Policies         = $null   # $null = pas encore chargées ; @() = tenant sans politique
    Selected         = $null
    Scope            = $null
    Members          = @()
    FormOpen         = $false
    Form             = @{}
    OpenAddAfterLoad = $false
    SearchSeq        = 0
    Confirm          = $null
    LastStatus       = $null
    LogCount         = 0
    LogVisible       = $false
    EmptyAction      = $null
}
$BrushConverter = New-Object System.Windows.Media.BrushConverter
#endregion

#region ---------- Utilitaires d'affichage ----------
function Get-Brush([string]$Hex) { $BrushConverter.ConvertFromString($Hex) }

function Show-El($Element, [bool]$Visible) {
    $Element.Visibility = if ($Visible) { [System.Windows.Visibility]::Visible } else { [System.Windows.Visibility]::Collapsed }
}

function Get-Plural([int]$Count, [string]$Singular, [string]$Plural) {
    if ($Count -gt 1) { "$Count $Plural" } else { "$Count $Singular" }
}

function Get-TypeLabel([string]$Type) {
    switch ($Type) {
        'SharedMailbox' { 'Partagée' }
        'UserMailbox' { 'Utilisateur' }
        'RoomMailbox' { 'Salle' }
        'EquipmentMailbox' { 'Équipement' }
        'MailUniversalSecurityGroup' { 'Groupe de sécurité' }
        'GroupMailbox' { 'Groupe Microsoft 365' }
        'MailUser' { 'Utilisateur externe' }
        default { if ($Type) { $Type } else { '—' } }
    }
}

function Write-Log([string]$Text, [string]$Kind = 'info') {
    $stamp = (Get-Date).ToString('HH:mm:ss')
    $prefix = if ($Kind -eq 'cmd') { 'PS> ' } else { '    ' }
    $UI.LogBox.AppendText("[$stamp] $prefix$Text`r`n")
    $UI.LogBox.ScrollToEnd()
    $App.LogCount++
    Update-LogToggle
}

function Update-LogToggle {
    $UI.ToggleLogBtn.Content = if ($App.LogVisible) { "Masquer le journal ($($App.LogCount))" } else { "Journal des commandes ($($App.LogCount))" }
}

function Show-Log([bool]$Visible) {
    $App.LogVisible = $Visible
    Show-El $UI.LogPanel $Visible
    Update-LogToggle
    if ($Visible) {
        $UI.LogPanel.UpdateLayout()
        $UI.LogBox.ScrollToEnd()
    }
}

function Show-Status {
    if ($App.Current) { return }
    Show-El $UI.Spinner $false
    $status = $App.LastStatus
    if (-not $status) {
        $UI.StatusText.Text = 'Prêt.'
        $UI.StatusText.Foreground = Get-Brush '#5A6573'
        return
    }
    switch ($status.Kind) {
        'success' { $glyph = '✓  '; $color = '#1C7A3A' }
        'error' { $glyph = '✕  '; $color = '#B42318' }
        'warn' { $glyph = '⚠  '; $color = '#8A5300' }
        default { $glyph = ''; $color = '#5A6573' }
    }
    $UI.StatusText.Text = $glyph + $status.Text
    $UI.StatusText.Foreground = Get-Brush $color
}

function Set-Status([string]$Text, [string]$Kind = 'info') {
    $App.LastStatus = @{ Text = $Text; Kind = $Kind }
    Show-Status
}

function Set-Busy([string]$Text) {
    if ($Text) {
        Show-El $UI.Spinner $true
        $UI.StatusText.Text = $Text
        $UI.StatusText.Foreground = Get-Brush '#5A6573'
    }
    else { Show-Status }
}

function Set-FieldError($Box, $Label, [string]$Message) {
    if ($Message) {
        $Box.Tag = 'error'
        $Label.Text = $Message
        Show-El $Label $true
    }
    else {
        $Box.Tag = $null
        Show-El $Label $false
    }
}
#endregion

#region ---------- File d'attente des commandes Exchange (runspace en arrière-plan) ----------
function Start-Worker {
    $runspace = [runspacefactory]::CreateRunspace()
    $runspace.ApartmentState = [System.Threading.ApartmentState]::STA
    $runspace.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
    $runspace.Open()
    $init = [powershell]::Create()
    $init.Runspace = $runspace
    [void]$init.AddScript($BackendScript).Invoke()
    if ($App.Demo) {
        $init.Commands.Clear()
        [void]$init.AddScript($DemoScript).Invoke()
    }
    if ($init.Streams.Error.Count) { throw $init.Streams.Error[0] }
    $init.Dispose()
    $App.Runspace = $runspace
}

function Invoke-Backend {
    param([string]$Name, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, $Context, [string]$Busy = 'Traitement en cours…')
    $App.Queue.Enqueue([pscustomobject]@{
            Name = $Name; Arguments = $Arguments; OnDone = $OnDone; Context = $Context; Busy = $Busy
            PS = $null; Handle = $null; InfoIndex = 0; WarnIndex = 0
        })
    Start-NextJob
}

function Start-NextJob {
    if ($App.Current -or $App.Queue.Count -eq 0) { return }
    $job = $App.Queue.Dequeue()
    $ps = [powershell]::Create()
    $ps.Runspace = $App.Runspace
    [void]$ps.AddCommand('Invoke-AclCommand').AddParameter('Name', $job.Name).AddParameter('Arguments', $job.Arguments)
    $job.PS = $ps
    $job.Handle = $ps.BeginInvoke()
    $App.Current = $job
    Set-Busy $job.Busy
}

function Receive-JobStreams($Job) {
    $info = $Job.PS.Streams.Information
    while ($Job.InfoIndex -lt $info.Count) {
        $record = $info[$Job.InfoIndex]
        $Job.InfoIndex++
        if ($record.Tags -contains 'CMD') { Write-Log ([string]$record.MessageData) 'cmd' }
        else {
            $message = [string]$record.MessageData
            Write-Log $message 'info'
            if ($UI.ConnectHint.Visibility -eq 'Visible' -and $message -match 'devicelogin|code') { $UI.ConnectHint.Text = $message }
        }
    }
    $warnings = $Job.PS.Streams.Warning
    while ($Job.WarnIndex -lt $warnings.Count) {
        Write-Log ('⚠ ' + $warnings[$Job.WarnIndex].Message) 'warn'
        $Job.WarnIndex++
    }
}

function Complete-Job {
    $job = $App.Current
    $result = $null
    try {
        $output = $job.PS.EndInvoke($job.Handle)
        if ($output.Count) { $result = $output[0] }
    }
    catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        $result = [pscustomobject]@{ Ok = $false; Data = $null; Error = $inner.Message }
    }
    if (-not $result) { $result = [pscustomobject]@{ Ok = $false; Data = $null; Error = "La commande $($job.Name) n'a renvoyé aucun résultat." } }
    Receive-JobStreams $job
    $job.PS.Dispose()
    $App.Current = $null
    Set-Busy $null
    if (-not $result.Ok) { Write-Log ('✕ ' + $result.Error) 'err' }
    try {
        if ($job.OnDone) { & $job.OnDone $result $job.Context }
    }
    catch {
        Write-Log ("✕ Erreur interne de l'interface : " + $_.Exception.Message) 'err'
    }
    finally {
        Start-NextJob
    }
}

$App.Timer = New-Object System.Windows.Threading.DispatcherTimer
$App.Timer.Interval = [TimeSpan]::FromMilliseconds(100)
$App.Timer.Add_Tick({
        $job = $App.Current
        if (-not $job) { return }
        Receive-JobStreams $job
        if ($job.Handle.IsCompleted) { Complete-Job }
    })
#endregion

#region ---------- Connexion ----------
function Set-ConnectFormEnabled([bool]$Enabled) {
    foreach ($c in @($UI.UpnBox, $UI.AuthDefault, $UI.AuthBrowser, $UI.AuthDevice, $UI.ConnectBtn)) { $c.IsEnabled = $Enabled }
}

function Update-EnvironmentView($Result) {
    $UI.ConnectBtn.Content = 'Se connecter'
    if (-not $Result.Ok) {
        $UI.ConnectErrorText.Text = "Impossible de charger le module ExchangeOnlineManagement : $($Result.Error)"
        Show-El $UI.ConnectError $true
        Set-ConnectFormEnabled $true
        return
    }
    $envInfo = $Result.Data
    $App.Env = $envInfo
    $edition = if ($envInfo.PSEdition -eq 'Core') { 'PowerShell' } else { 'Windows PowerShell' }
    if (-not $envInfo.ModuleInstalled) {
        Show-El $UI.ModulePanel $true
        Show-El $UI.ConnectForm $false
        $UI.EnvText.Text = "$edition $($envInfo.PSVersion)"
        return
    }
    Show-El $UI.ModulePanel $false
    Show-El $UI.ConnectForm $true
    Show-El $UI.AuthBrowser $envInfo.CanDisableWam
    Show-El $UI.AuthDevice $envInfo.CanUseDevice
    $UI.EnvText.Text = "Module ExchangeOnlineManagement $($envInfo.ModuleVersion)  ·  $edition $($envInfo.PSVersion)"
    Set-ConnectFormEnabled $true
    [void]$UI.UpnBox.Focus()
}

function Initialize-Environment {
    Set-ConnectFormEnabled $false
    $UI.ConnectBtn.Content = 'Chargement du module…'
    Invoke-Backend -Name 'Get-AclEnvironment' -Busy 'Chargement du module ExchangeOnlineManagement…' -OnDone {
        param($r)
        Update-EnvironmentView $r
    }
}

function Install-ExchangeModule {
    $UI.InstallBtn.IsEnabled = $false
    $UI.InstallBtn.Content = 'Installation…'
    Show-El $UI.ModuleError $false
    Invoke-Backend -Name 'Install-AclModule' -Busy 'Installation du module ExchangeOnlineManagement (1 à 2 minutes)…' -OnDone {
        param($r)
        $UI.InstallBtn.IsEnabled = $true
        $UI.InstallBtn.Content = 'Installer le module'
        if (-not $r.Ok) {
            $UI.ModuleError.Text = "L'installation a échoué : $($r.Error) Vous pouvez aussi lancer vous-même : Install-Module ExchangeOnlineManagement -Scope CurrentUser"
            Show-El $UI.ModuleError $true
            return
        }
        Set-Status 'Module ExchangeOnlineManagement installé.' 'success'
        Update-EnvironmentView $r
    }
}

function Start-Connect {
    $upn = $UI.UpnBox.Text.Trim()
    if ($upn -and $upn -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        Set-FieldError $UI.UpnBox $UI.UpnError "Saisissez une adresse complète (par ex. admin@contoso.onmicrosoft.com) ou laissez le champ vide."
        return
    }
    Set-FieldError $UI.UpnBox $UI.UpnError $null
    $method = if ($UI.AuthBrowser.IsChecked) { 'Browser' } elseif ($UI.AuthDevice.IsChecked) { 'Device' } else { 'Default' }
    Show-El $UI.ConnectError $false
    Set-ConnectFormEnabled $false
    $UI.ConnectBtn.Content = 'Connexion…'
    $visibleConsole = -not $script:ShellReady -or [AclShell]::HasVisibleConsole()
    $UI.ConnectHint.Text = switch ($method) {
        'Browser' { "Terminez l'authentification dans le navigateur qui vient de s'ouvrir." }
        'Device' {
            if ($visibleConsole) { "Le code de connexion et l'adresse à ouvrir s'affichent dans le journal ci-dessous (ou dans la fenêtre PowerShell)." }
            else { "Le code de connexion et l'adresse à ouvrir s'affichent dans le journal ci-dessous." }
        }
        default { "Terminez l'authentification dans la fenêtre Microsoft qui vient de s'ouvrir. Elle peut apparaître derrière cette fenêtre." }
    }
    Show-El $UI.ConnectHint $true
    if ($method -eq 'Device') { Show-Log $true }
    if ($script:ShellReady) {
        try { [AclShell]::MoveHiddenConsoleUnder((New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle) } catch { }
    }
    Invoke-Backend -Name 'Connect-AclTenant' -Arguments @{ UserPrincipalName = $upn; Method = $method } -Busy 'Connexion à Exchange Online…' -OnDone {
        param($r)
        $UI.ConnectBtn.Content = 'Se connecter'
        Set-ConnectFormEnabled $true
        Show-El $UI.ConnectHint $false
        if (-not $r.Ok) {
            $UI.ConnectErrorText.Text = "La connexion a échoué : $($r.Error)`nSi la fenêtre de connexion ne s'ouvre pas, choisissez « Navigateur web » puis réessayez."
            Show-El $UI.ConnectError $true
            Set-Status 'La connexion à Exchange Online a échoué.' 'error'
            return
        }
        $App.Session = $r.Data
        Update-Header
        Set-View 'main'
        Set-RightPane 'none'
        Set-Status "Connecté au tenant $($r.Data.Tenant)." 'success'
        Update-PolicyList
    }
}

function Update-Header {
    if ($App.Session) {
        $UI.ConnDot.Fill = Get-Brush '#1C7A3A'
        $UI.ConnText.Text = $App.Session.UserPrincipalName
        $UI.ConnText.Foreground = Get-Brush '#1F2A37'
        $sameDomain = $App.Session.Tenant -and $App.Session.UserPrincipalName -like "*@$($App.Session.Tenant)"
        $UI.TenantText.Text = if ($sameDomain) { '' } else { $App.Session.Tenant }
        Show-El $UI.DisconnectBtn $true
    }
    else {
        $UI.ConnDot.Fill = Get-Brush '#B8C0CA'
        $UI.ConnText.Text = 'Non connecté'
        $UI.ConnText.Foreground = Get-Brush '#5A6573'
        $UI.TenantText.Text = ''
        Show-El $UI.DisconnectBtn $false
    }
}

function Reset-Session {
    $App.Session = $null
    $App.Selected = $null
    $App.Policies = $null
    $App.Scope = $null
    $App.Members = @()
    $App.FormOpen = $false
    $UI.PolicyList.ItemsSource = $null
    Update-Header
    Set-View 'connect'
    Set-RightPane 'none'
}

function Set-View([string]$View) {
    Show-El $UI.ConnectView ($View -eq 'connect')
    Show-El $UI.MainView ($View -eq 'main')
}

function Set-RightPane([string]$Mode) {
    if ($null -eq $App.Policies) {
        $UI.NoSelTitle.Text = 'Chargement des applications…'
        $UI.NoSelText.Text = ''
    }
    elseif ($App.Policies.Count) {
        $UI.NoSelTitle.Text = 'Choisissez une application dans la liste'
        $UI.NoSelText.Text = "Vous verrez les boîtes aux lettres auxquelles elle a accès (ou dont elle est exclue), et pourrez en ajouter, en retirer et tester l'accès."
    }
    else {
        $UI.NoSelTitle.Text = 'Aucune application encadrée pour le moment'
        $UI.NoSelText.Text = "Créez une politique pour limiter les boîtes aux lettres auxquelles une application Entra peut accéder (bouton « Créer une politique » à gauche)."
    }
    Show-El $UI.NoSelection ($Mode -eq 'none')
    Show-El $UI.DetailView ($Mode -eq 'detail')
    Show-El $UI.PolicyFormView ($Mode -eq 'form')
}
#endregion

#region ---------- Politiques ----------
function ConvertTo-PolicyItem($Policy) {
    $restrict = $Policy.AccessRight -eq 'RestrictAccess'
    [pscustomobject]@{
        Identity         = $Policy.Identity
        AppId            = $Policy.AppId
        Description      = $Policy.Description
        AccessRight      = $Policy.AccessRight
        ScopeName        = $Policy.ScopeName
        ScopeIdentity    = $Policy.ScopeIdentity
        ScopeIdentityRaw = $Policy.ScopeIdentityRaw
        Title            = if ($Policy.Description) { $Policy.Description } else { $Policy.ScopeName }
        AccessLabel      = if ($restrict) { 'Restreint au groupe' } else { 'Groupe exclu' }
        BadgeBg          = if ($restrict) { '#E6EAEE' } else { '#FFF3D6' }
        BadgeFg          = if ($restrict) { '#1F2A37' } else { '#8A5300' }
        WarnText         = if ($Policy.IsValid -eq $false) { '⚠ Politique invalide (groupe supprimé ?)' } else { '' }
    }
}

function Update-PolicyList {
    param([string]$SelectIdentity, [hashtable]$SelectMatch)
    Show-El $UI.PolicySkeleton $true
    Show-El $UI.PolicyList $false
    Show-El $UI.PolicyEmpty $false
    Show-El $UI.PolicyError $false
    $UI.PolicyCount.Text = ''
    Invoke-Backend -Name 'Get-AclPolicies' -Busy "Chargement des politiques d'accès…" -Context @{ Select = $SelectIdentity; Match = $SelectMatch } -OnDone {
        param($r, $ctx)
        Show-El $UI.PolicySkeleton $false
        if (-not $r.Ok) {
            $UI.PolicyErrorText.Text = $r.Error
            Show-El $UI.PolicyError $true
            if (-not $App.FormOpen -and -not $App.Selected) { Set-RightPane 'blank' }
            return
        }
        $items = @(@($r.Data) | Where-Object { $_ } | ForEach-Object { ConvertTo-PolicyItem $_ } | Sort-Object Title)
        $App.Policies = $items
        $UI.PolicyCount.Text = "$($items.Count)"
        Show-El $UI.NewPolicyBtn ($items.Count -gt 0)
        if (-not $items.Count) {
            $UI.PolicyList.ItemsSource = $null
            Show-El $UI.PolicyEmpty $true
            if (-not $App.FormOpen) { $App.Selected = $null; Set-RightPane 'none' }
            return
        }
        Show-El $UI.PolicyList $true
        $UI.PolicyList.ItemsSource = [object[]]$items
        $target = $null
        if ($ctx.Match) { $target = $items | Where-Object { $_.AppId -eq $ctx.Match.AppId -and $_.ScopeName -eq $ctx.Match.ScopeName } | Select-Object -First 1 }
        if (-not $target -and $ctx.Select) { $target = $items | Where-Object { $_.Identity -eq $ctx.Select } | Select-Object -First 1 }
        if (-not $target -and -not $App.FormOpen) { $target = $items[0] }
        if ($target) { $UI.PolicyList.SelectedItem = $target }
        elseif (-not $App.FormOpen) { Set-RightPane 'none' }
    }
}

function Show-Policy($Policy) {
    $App.Selected = $Policy
    $App.Scope = $null
    $App.Members = @()
    $App.FormOpen = $false
    Set-RightPane 'detail'
    $restrict = $Policy.AccessRight -eq 'RestrictAccess'
    $UI.DetailTitle.Text = $Policy.Title
    $UI.DetailAppId.Text = $Policy.AppId
    $UI.DetailGroup.Text = "$($Policy.ScopeName)   ·   chargement…"
    $UI.AccessBadgeText.Text = $Policy.AccessRight
    $UI.AccessBadge.Background = Get-Brush $Policy.BadgeBg
    $UI.AccessBadgeText.Foreground = Get-Brush $Policy.BadgeFg
    if ($restrict) {
        $UI.AccessSentence.Text = "L'application n'accède qu'aux boîtes membres du groupe ci-dessous."
        $UI.MembersHeading.Text = "Boîtes accessibles à l'application"
        $UI.AddSubtitle.Text = "Les boîtes cochées deviendront accessibles à l'application."
    }
    else {
        $UI.AccessSentence.Text = "L'application accède à toutes les boîtes du tenant, sauf celles membres du groupe ci-dessous."
        $UI.MembersHeading.Text = "Boîtes exclues (inaccessibles à l'application)"
        $UI.AddSubtitle.Text = "Les boîtes cochées seront exclues : l'application n'y aura plus accès."
    }
    Show-El $UI.AddPanel $false
    $UI.MemberFilter.Text = ''
    $UI.AdhocBox.Text = ''
    Show-El $UI.AdhocPill $false
    $UI.AdhocNote.Text = ''
    Update-MemberList
}

function Start-DeletePolicy {
    $policy = $App.Selected
    if (-not $policy) { return }
    $others = @($App.Policies | Where-Object { $_.AppId -eq $policy.AppId -and $_.Identity -ne $policy.Identity })
    if ($policy.AccessRight -eq 'RestrictAccess') {
        if ($others.Count) {
            $body = "L'application perdra l'accès aux boîtes de ce groupe, sauf celles couvertes par ses $($others.Count) autre(s) politique(s)."
        }
        else {
            $body = "Sans cette politique, l'application pourra de nouveau accéder à TOUTES les boîtes aux lettres du tenant, dans la limite de ses permissions Microsoft Graph."
        }
    }
    else {
        $body = "Les boîtes du groupe ne seront plus exclues : l'application pourra y accéder."
    }
    $body += " Le groupe « $($policy.ScopeName) » et ses membres sont conservés."
    Show-Confirm -Title "Supprimer la politique « $($policy.Title) » ?" -Body $body -TypeToConfirm 'SUPPRIMER' `
        -OkText 'Supprimer la politique' -Context $policy -OnConfirm {
        param($ctx)
        Invoke-Backend -Name 'Remove-AclPolicy' -Arguments @{ Identity = $ctx.Identity } -Context $ctx -Busy "Suppression de la politique…" -OnDone {
            param($r, $ctx)
            if (-not $r.Ok) {
                Set-Status "La politique n'a pas été supprimée : $($r.Error)" 'error'
                return
            }
            $App.Selected = $null
            Set-RightPane 'none'
            Set-Status "Politique « $($ctx.Title) » supprimée. Le groupe $($ctx.ScopeName) est conservé." 'success'
            Update-PolicyList
        }
    }
}
#endregion

#region ---------- Boîtes du groupe ----------
function New-MemberRow($Mailbox) {
    [pscustomobject]@{
        Name                 = [string]$Mailbox.Name
        PrimarySmtpAddress   = [string]$Mailbox.PrimarySmtpAddress
        RecipientTypeDetails = [string]$Mailbox.RecipientTypeDetails
        TypeLabel            = Get-TypeLabel $Mailbox.RecipientTypeDetails
        AccessState          = 'None'
        AccessLabel          = '—'
        AccessTip            = 'Pas encore testé'
    }
}

function Set-MembersState([string]$State) {
    Show-El $UI.MembersSkeleton ($State -eq 'loading')
    Show-El $UI.MembersError ($State -eq 'error')
    if ($State -ne 'ready') {
        Show-El $UI.MembersGrid ($State -eq 'loading')
        Show-El $UI.MembersEmpty $false
        $UI.MembersGrid.ItemsSource = $null
        $UI.MemberCount.Text = ''
    }
    Update-MemberButtons
}

function Update-MemberList {
    $policy = $App.Selected
    if (-not $policy) { return }
    $App.Scope = $null
    Set-MembersState 'loading'
    $arguments = @{ ScopeIdentityRaw = $policy.ScopeIdentityRaw; ScopeIdentity = $policy.ScopeIdentity; ScopeName = $policy.ScopeName }
    Invoke-Backend -Name 'Get-AclScope' -Arguments $arguments -Context $policy.Identity -Busy "Chargement des boîtes du groupe $($policy.ScopeName)…" -OnDone {
        param($r, $ctx)
        if (-not $App.Selected -or $App.Selected.Identity -ne $ctx) { return }
        if (-not $r.Ok) {
            $UI.MembersErrorText.Text = $r.Error
            $UI.DetailGroup.Text = $App.Selected.ScopeName
            Set-MembersState 'error'
            return
        }
        $App.Scope = $r.Data.Group
        $UI.DetailGroup.Text = "$($r.Data.Group.Name)   ·   $($r.Data.Group.PrimarySmtpAddress)"
        $App.Members = @(@($r.Data.Members) | Where-Object { $_ } | ForEach-Object { New-MemberRow $_ } | Sort-Object Name)
        Set-MembersState 'ready'
        Show-Members
        if ($App.OpenAddAfterLoad) {
            $App.OpenAddAfterLoad = $false
            Open-AddPanel
        }
    }
}

function Show-Members {
    $filter = $UI.MemberFilter.Text.Trim()
    $all = @($App.Members)
    if ($filter) {
        $pattern = '*' + [System.Management.Automation.WildcardPattern]::Escape($filter) + '*'
        $rows = @($all | Where-Object { $_.Name -like $pattern -or $_.PrimarySmtpAddress -like $pattern })
        $UI.MemberCount.Text = "$($rows.Count) sur $($all.Count)"
    }
    else {
        $rows = $all
        $UI.MemberCount.Text = "$($all.Count)"
    }
    $UI.MembersGrid.ItemsSource = [object[]]$rows
    $restrict = $App.Selected.AccessRight -eq 'RestrictAccess'
    if ($all.Count -eq 0) {
        $UI.MembersEmptyTitle.Text = 'Aucune boîte dans ce groupe'
        $UI.MembersEmptyText.Text = if ($restrict) {
            "L'application n'a donc accès à aucune boîte aux lettres. Ajoutez celles qu'elle doit pouvoir utiliser."
        }
        else {
            "Aucune boîte n'est exclue : l'application accède à toutes les boîtes du tenant."
        }
        $UI.MembersEmptyBtn.Content = 'Ajouter des boîtes…'
        $App.EmptyAction = 'add'
        Show-El $UI.MembersGrid $false
        Show-El $UI.MembersEmpty $true
    }
    elseif ($rows.Count -eq 0) {
        $UI.MembersEmptyTitle.Text = "Aucune boîte ne correspond à « $filter »"
        $UI.MembersEmptyText.Text = 'Le filtre porte sur le nom et l''adresse.'
        $UI.MembersEmptyBtn.Content = 'Effacer le filtre'
        $App.EmptyAction = 'clear'
        Show-El $UI.MembersGrid $false
        Show-El $UI.MembersEmpty $true
    }
    else {
        Show-El $UI.MembersEmpty $false
        Show-El $UI.MembersGrid $true
    }
    Update-EmptyAction
    Update-MemberButtons
}

# Le bouton « Ajouter des boîtes… » de l'état vide ferait doublon quand le panneau d'ajout est déjà ouvert.
function Update-EmptyAction {
    $panelOpen = $UI.AddPanel.Visibility -eq 'Visible'
    Show-El $UI.MembersEmptyBtn (-not ($App.EmptyAction -eq 'add' -and $panelOpen))
}

function Update-MemberButtons {
    $ready = [bool]$App.Scope
    $selected = $UI.MembersGrid.SelectedItems.Count
    $visible = $UI.MembersGrid.Items.Count
    $UI.RemoveBtn.IsEnabled = $ready -and $selected -gt 0
    $UI.RemoveBtn.Content = if ($selected -gt 0) { "Retirer ($selected)" } else { 'Retirer' }
    $UI.RemoveBtn.ToolTip = if ($selected -gt 0) { 'Retirer les boîtes sélectionnées du groupe (touche Suppr)' } else { 'Sélectionnez une ou plusieurs boîtes dans la liste.' }
    $UI.TestBtn.IsEnabled = $ready -and $visible -gt 0
    $UI.TestBtn.Content = if ($selected -gt 0) { "Tester la sélection ($selected)" } else { "Tester l'accès" }
    $UI.TestBtn.ToolTip = if ($selected -gt 0) { 'Tester les boîtes sélectionnées' } else { 'Tester toutes les boîtes affichées (Test-ApplicationAccessPolicy)' }
    $UI.AddBtn.IsEnabled = $ready
}

function Set-RowAccess($Row, $Result) {
    $time = (Get-Date).ToString('HH:mm')
    if (-not $Result) { $Row.AccessState = 'Error'; $Row.AccessLabel = 'Erreur'; $Row.AccessTip = 'Aucun résultat reçu.'; return }
    switch ($Result.State) {
        'Granted' { $Row.AccessState = 'Granted'; $Row.AccessLabel = 'Accordé'; $Row.AccessTip = "Testé à $time ($($Result.Raw))" }
        'Denied' { $Row.AccessState = 'Denied'; $Row.AccessLabel = 'Refusé'; $Row.AccessTip = "Testé à $time ($($Result.Raw))" }
        'Unknown' { $Row.AccessState = 'Unknown'; $Row.AccessLabel = $Result.Raw; $Row.AccessTip = "Résultat non reconnu, testé à $time" }
        default { $Row.AccessState = 'Error'; $Row.AccessLabel = 'Erreur'; $Row.AccessTip = $Result.Error }
    }
}

function Start-AccessTest {
    $rows = @($UI.MembersGrid.SelectedItems)
    if (-not $rows.Count) { $rows = @($UI.MembersGrid.Items) }
    if (-not $rows.Count -or -not $App.Selected) { return }
    foreach ($row in $rows) { $row.AccessState = 'Pending'; $row.AccessLabel = 'Test…'; $row.AccessTip = $null }
    $UI.MembersGrid.Items.Refresh()
    $UI.TestBtn.IsEnabled = $false
    $identities = [string[]]@($rows | ForEach-Object { $_.PrimarySmtpAddress })
    $context = @{ Policy = $App.Selected.Identity; Rows = $rows; Restrict = ($App.Selected.AccessRight -eq 'RestrictAccess') }
    Invoke-Backend -Name 'Test-AclAccess' -Arguments @{ AppId = $App.Selected.AppId; Identities = $identities } -Context $context `
        -Busy ("Test de l'accès pour " + (Get-Plural $identities.Count 'boîte' 'boîtes') + '…') -OnDone {
        param($r, $ctx)
        $byIdentity = @{}
        if ($r.Ok) { foreach ($x in @($r.Data)) { if ($x) { $byIdentity[$x.Identity] = $x } } }
        foreach ($row in $ctx.Rows) {
            if ($r.Ok) { Set-RowAccess $row $byIdentity[$row.PrimarySmtpAddress] }
            else { Set-RowAccess $row ([pscustomobject]@{ State = 'Error'; Error = $r.Error }) }
        }
        if ($App.Selected -and $App.Selected.Identity -eq $ctx.Policy) {
            $UI.MembersGrid.Items.Refresh()
            Update-MemberButtons
        }
        $granted = @($ctx.Rows | Where-Object { $_.AccessState -eq 'Granted' }).Count
        $denied = @($ctx.Rows | Where-Object { $_.AccessState -eq 'Denied' }).Count
        $failed = @($ctx.Rows | Where-Object { $_.AccessState -in 'Error', 'Unknown' }).Count
        $expected = if ($ctx.Restrict) { 'Granted' } else { 'Denied' }
        $unexpected = @($ctx.Rows | Where-Object { $_.AccessState -in 'Granted', 'Denied' -and $_.AccessState -ne $expected }).Count
        $text = "Test terminé : $granted accordé(s), $denied refusé(s)"
        if ($failed) { $text += ", $failed en erreur (survolez « Erreur » pour le détail)" }
        if ($unexpected) {
            Set-Status ($text + ". $unexpected résultat(s) inattendu(s) : une modification récente n'est peut-être pas encore appliquée.") 'warn'
        }
        elseif ($failed) { Set-Status ($text + '.') 'warn' }
        else { Set-Status ($text + '.') 'success' }
    }
}

function Start-RemoveMembers {
    $rows = @($UI.MembersGrid.SelectedItems)
    if (-not $rows.Count -or -not $App.Scope) { return }
    $policy = $App.Selected
    $label = Get-Plural $rows.Count 'boîte' 'boîtes'
    $body = if ($policy.AccessRight -eq 'RestrictAccess') {
        "L'application « $($policy.Title) » n'aura plus accès à ces boîtes aux lettres."
    }
    else {
        "Ces boîtes ne seront plus exclues : l'application « $($policy.Title) » pourra y accéder."
    }
    $body += ' Les boîtes elles-mêmes ne sont pas modifiées.'
    Show-Confirm -Title "Retirer $label du groupe $($App.Scope.Name) ?" -Body $body -Items @($rows | ForEach-Object { $_.PrimarySmtpAddress }) `
        -OkText "Retirer $label" -Context @{ Rows = $rows; Policy = $policy.Identity; Group = $App.Scope.PrimarySmtpAddress; GroupName = $App.Scope.Name } -OnConfirm {
        param($ctx)
        $addresses = [string[]]@($ctx.Rows | ForEach-Object { $_.PrimarySmtpAddress })
        Invoke-Backend -Name 'Remove-AclMembers' -Arguments @{ Group = $ctx.Group; Members = $addresses } -Context $ctx `
            -Busy ('Retrait de ' + (Get-Plural $addresses.Count 'boîte' 'boîtes') + '…') -OnDone {
            param($r, $ctx)
            if (-not $r.Ok) { Set-Status "Le retrait a échoué : $($r.Error)" 'error'; return }
            $done = @(@($r.Data) | Where-Object { $_ -and $_.Ok } | ForEach-Object { $_.Address })
            $failed = @(@($r.Data) | Where-Object { $_ -and -not $_.Ok })
            if ($App.Selected -and $App.Selected.Identity -eq $ctx.Policy) {
                $App.Members = @($App.Members | Where-Object { $done -notcontains $_.PrimarySmtpAddress })
                Show-Members
            }
            if ($failed.Count) {
                foreach ($f in $failed) { Write-Log "✕ $($f.Address) : $($f.Note)" 'err' }
                Set-Status ("$($done.Count) retirée(s), $($failed.Count) échec(s) : $($failed[0].Address) — $($failed[0].Note)") 'error'
            }
            else {
                Set-Status ((Get-Plural $done.Count 'boîte retirée' 'boîtes retirées') + " du groupe $($ctx.GroupName).") 'success'
            }
        }
    }
}

function Start-AdhocTest {
    $address = $UI.AdhocBox.Text.Trim()
    if (-not $App.Selected) { return }
    if (-not $address) {
        Show-El $UI.AdhocPill $false
        $UI.AdhocNote.Text = 'Saisissez une adresse e-mail ou le nom d''une boîte.'
        $UI.AdhocNote.Foreground = Get-Brush '#B42318'
        return
    }
    Show-El $UI.AdhocPill $false
    $UI.AdhocNote.Foreground = Get-Brush '#5A6573'
    $UI.AdhocNote.Text = 'Test en cours…'
    $UI.AdhocBtn.IsEnabled = $false
    Invoke-Backend -Name 'Test-AclAccess' -Arguments @{ AppId = $App.Selected.AppId; Identities = [string[]]@($address) } `
        -Context @{ Policy = $App.Selected.Identity; Address = $address } -Busy "Test de l'accès à $address…" -OnDone {
        param($r, $ctx)
        $UI.AdhocBtn.IsEnabled = $true
        if (-not $App.Selected -or $App.Selected.Identity -ne $ctx.Policy) { return }
        $x = if ($r.Ok) { @($r.Data)[0] } else { $null }
        $UI.AdhocNote.Foreground = Get-Brush '#5A6573'
        if (-not $x -or $x.State -eq 'Error') {
            $UI.AdhocPill.Background = Get-Brush '#FDECEA'
            $UI.AdhocPillText.Foreground = Get-Brush '#B42318'
            $UI.AdhocPillText.Text = 'Erreur'
            $UI.AdhocNote.Text = if ($x) { $x.Error } else { $r.Error }
        }
        else {
            $granted = $x.State -eq 'Granted'
            $UI.AdhocPill.Background = Get-Brush $(if ($granted) { '#E7F4EC' } elseif ($x.State -eq 'Denied') { '#FDECEA' } else { '#FFF3D6' })
            $UI.AdhocPillText.Foreground = Get-Brush $(if ($granted) { '#1C7A3A' } elseif ($x.State -eq 'Denied') { '#B42318' } else { '#8A5300' })
            $UI.AdhocPillText.Text = if ($granted) { 'Accordé' } elseif ($x.State -eq 'Denied') { 'Refusé' } else { $x.Raw }
            $isMember = @($App.Members | Where-Object { $_.PrimarySmtpAddress -eq $ctx.Address }).Count -gt 0
            $UI.AdhocNote.Text = if ($isMember) { "$($ctx.Address) est membre du groupe." } else { "Résultat pour $($ctx.Address)." }
        }
        Show-El $UI.AdhocPill $true
    }
}
#endregion

#region ---------- Ajout de boîtes ----------
function Open-AddPanel {
    if (-not $App.Scope) { return }
    Show-El $UI.AddPanel $true
    Update-EmptyAction
    [void]$UI.AddSearchBox.Focus()
    Start-MailboxSearch
}

function Get-SearchKind {
    if ($UI.KindUser.IsChecked) { 'User' } elseif ($UI.KindAll.IsChecked) { 'All' } else { 'Shared' }
}

function Start-MailboxSearch {
    if ($UI.AddPanel.Visibility -ne 'Visible') { return }
    $query = $UI.AddSearchBox.Text.Trim()
    $kind = Get-SearchKind
    $App.SearchSeq++
    Show-El $UI.AddLoading $true
    Show-El $UI.AddResults $false
    Show-El $UI.AddEmpty $false
    Show-El $UI.AddError $false
    Show-El $UI.AddNote $false
    $UI.AddResults.ItemsSource = $null
    Update-AddSelection
    Invoke-Backend -Name 'Find-AclMailboxes' -Arguments @{ Query = $query; Kind = $kind } -Context @{ Seq = $App.SearchSeq; Query = $query; Kind = $kind } `
        -Busy 'Recherche des boîtes aux lettres…' -OnDone {
        param($r, $ctx)
        if ($ctx.Seq -ne $App.SearchSeq) { return }
        Show-El $UI.AddLoading $false
        if (-not $r.Ok) {
            $UI.AddErrorText.Text = "La recherche a échoué : $($r.Error)"
            Show-El $UI.AddError $true
            return
        }
        $memberAddresses = @($App.Members | ForEach-Object { $_.PrimarySmtpAddress })
        $items = @(@($r.Data.Items) | Where-Object { $_ } | ForEach-Object {
                $isMember = $memberAddresses -contains $_.PrimarySmtpAddress
                [pscustomobject]@{
                    Name                 = $_.Name
                    PrimarySmtpAddress   = $_.PrimarySmtpAddress
                    RecipientTypeDetails = $_.RecipientTypeDetails
                    TypeLabel            = Get-TypeLabel $_.RecipientTypeDetails
                    IsMember             = $isMember
                    MemberNote           = if ($isMember) { '  ·  déjà dans le groupe' } else { '' }
                }
            })
        $kindLabel = switch ($ctx.Kind) { 'Shared' { 'partagée' } 'User' { 'utilisateur' } default { '' } }
        if (-not $items.Count) {
            $UI.AddEmpty.Text = if ($ctx.Query) { "Aucune boîte $kindLabel ne correspond à « $($ctx.Query) ». Vérifiez l'orthographe ou changez de type." }
            else { "Aucune boîte $kindLabel dans ce tenant." }
            Show-El $UI.AddEmpty $true
        }
        else {
            $UI.AddResults.ItemsSource = [object[]]$items
            Show-El $UI.AddResults $true
        }
        if ($r.Data.Truncated) {
            $UI.AddNote.Text = 'Seuls les 200 premiers résultats sont affichés : précisez la recherche.'
            Show-El $UI.AddNote $true
        }
        Update-AddSelection
    }
}

function Update-AddSelection {
    $count = $UI.AddResults.SelectedItems.Count
    $UI.AddConfirmBtn.IsEnabled = $count -gt 0
    $UI.AddConfirmBtn.Content = if ($count -gt 0) { 'Ajouter ' + (Get-Plural $count 'boîte' 'boîtes') } else { 'Ajouter' }
    $UI.AddConfirmBtn.ToolTip = if ($count -gt 0) { $null } else { 'Cochez au moins une boîte dans la liste.' }
    $UI.AddSelText.Text = if ($count -gt 0) { Get-Plural $count 'boîte sélectionnée' 'boîtes sélectionnées' } else { 'Cochez les boîtes à ajouter.' }
}

function Start-AddMembers {
    $items = @($UI.AddResults.SelectedItems)
    if (-not $items.Count -or -not $App.Scope) { return }
    $UI.AddConfirmBtn.IsEnabled = $false
    $UI.AddConfirmBtn.Content = 'Ajout…'
    $addresses = [string[]]@($items | ForEach-Object { $_.PrimarySmtpAddress })
    Invoke-Backend -Name 'Add-AclMembers' -Arguments @{ Group = $App.Scope.PrimarySmtpAddress; Members = $addresses } `
        -Context @{ Policy = $App.Selected.Identity; Items = $items; GroupName = $App.Scope.Name } `
        -Busy ('Ajout de ' + (Get-Plural $addresses.Count 'boîte' 'boîtes') + " au groupe $($App.Scope.Name)…") -OnDone {
        param($r, $ctx)
        if (-not $r.Ok) {
            Set-Status "L'ajout a échoué : $($r.Error)" 'error'
            Update-AddSelection
            return
        }
        $done = @(@($r.Data) | Where-Object { $_ -and $_.Ok } | ForEach-Object { $_.Address })
        $failed = @(@($r.Data) | Where-Object { $_ -and -not $_.Ok })
        if ($App.Selected -and $App.Selected.Identity -eq $ctx.Policy) {
            $existing = @($App.Members | ForEach-Object { $_.PrimarySmtpAddress })
            $members = [System.Collections.ArrayList]@($App.Members)
            foreach ($item in $ctx.Items) {
                if ($done -contains $item.PrimarySmtpAddress) {
                    $item.IsMember = $true
                    $item.MemberNote = '  ·  déjà dans le groupe'
                    if ($existing -notcontains $item.PrimarySmtpAddress) { [void]$members.Add((New-MemberRow $item)) }
                }
            }
            $App.Members = @($members | Sort-Object Name)
            Show-Members
            $UI.AddResults.UnselectAll()
            $UI.AddResults.Items.Refresh()
        }
        if ($failed.Count) {
            foreach ($f in $failed) { Write-Log "✕ $($f.Address) : $($f.Note)" 'err' }
            Set-Status ("$($done.Count) ajoutée(s), $($failed.Count) échec(s) : $($failed[0].Address) — $($failed[0].Note)") 'error'
        }
        else {
            Set-Status ((Get-Plural $done.Count 'boîte ajoutée' 'boîtes ajoutées') + " au groupe $($ctx.GroupName). Vérifiez avec « Tester l'accès ».") 'success'
        }
        Update-AddSelection
    }
}
#endregion

#region ---------- Nouvelle politique ----------
function ConvertTo-Alias([string]$Text) {
    $normalized = $Text.Normalize([System.Text.NormalizationForm]::FormD)
    $builder = New-Object System.Text.StringBuilder
    foreach ($c in $normalized.ToCharArray()) {
        if ([System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($c) -ne [System.Globalization.UnicodeCategory]::NonSpacingMark) { [void]$builder.Append($c) }
    }
    $builder.ToString() -replace '[^A-Za-z0-9]', ''
}

function Open-PolicyForm {
    $App.FormOpen = $true
    $App.Selected = $null
    $UI.PolicyList.SelectedIndex = -1
    Set-RightPane 'form'
    $App.Form = @{ Suppress = $true; AliasTouched = $false; SmtpTouched = $false; DescTouched = $false; GroupsLoaded = $false; GroupsLoading = $false }
    foreach ($box in @($UI.FAppId, $UI.FDescription, $UI.FGroupName, $UI.FAlias, $UI.FSmtpLocal)) { $box.Text = ''; $box.Tag = $null }
    foreach ($label in @($UI.FAppIdError, $UI.FGroupNameError, $UI.FAliasError, $UI.FError)) { Show-El $label $false }
    $UI.FHide.IsChecked = $true
    $UI.FGroupNew.IsChecked = $true
    $UI.FRestrict.IsChecked = $true
    $UI.FExisting.ItemsSource = $null
    $UI.FExistingStatus.Text = ''
    $domains = @($App.Session.Domains | ForEach-Object { $_.Name })
    $UI.FDomain.ItemsSource = [object[]]$domains
    $preferred = if ($App.Session.Tenant) { $App.Session.Tenant } else { $domains | Select-Object -First 1 }
    $UI.FDomain.SelectedItem = $preferred
    $UI.FSubmitBtn.IsEnabled = $true
    $UI.FSubmitBtn.Content = 'Créer la politique'
    $UI.FCancelBtn.IsEnabled = $true
    $App.Form.Suppress = $false
    Update-GroupModeView
    Update-PolicyPreview
    [void]$UI.FAppId.Focus()
}

function Close-PolicyForm {
    $App.FormOpen = $false
    if ($App.Policies.Count) { $UI.PolicyList.SelectedItem = $App.Policies[0] }
    else { Set-RightPane 'none' }
}

function Update-GroupModeView {
    $isNew = [bool]$UI.FGroupNew.IsChecked
    Show-El $UI.FNewPanel $isNew
    Show-El $UI.FExistingPanel (-not $isNew)
    if (-not $isNew -and -not $App.Form.GroupsLoaded -and -not $App.Form.GroupsLoading) { Update-GroupChoices }
    Update-PolicyPreview
}

function Update-GroupChoices {
    $App.Form.GroupsLoading = $true
    $UI.FExisting.IsEnabled = $false
    $UI.FExistingStatus.Foreground = Get-Brush '#5A6573'
    $UI.FExistingStatus.Text = 'Chargement des groupes de sécurité…'
    Invoke-Backend -Name 'Get-AclGroupChoices' -Busy 'Chargement des groupes de sécurité…' -OnDone {
        param($r)
        $App.Form.GroupsLoading = $false
        $UI.FExisting.IsEnabled = $true
        if (-not $r.Ok) {
            $UI.FExistingStatus.Foreground = Get-Brush '#B42318'
            $UI.FExistingStatus.Text = "Impossible de charger les groupes : $($r.Error) Ouvrez la liste pour réessayer."
            return
        }
        $items = @(@($r.Data) | Where-Object { $_ })
        $App.Form.GroupsLoaded = $true
        $UI.FExisting.ItemsSource = [object[]]$items
        $UI.FExistingStatus.Text = if ($items.Count) { (Get-Plural $items.Count 'groupe disponible' 'groupes disponibles') + '.' }
        else { 'Aucun groupe de sécurité à extension messagerie dans ce tenant : choisissez « Créer un groupe ».' }
    }
}

function Get-PolicyFormValues {
    $isNew = [bool]$UI.FGroupNew.IsChecked
    $groupName = $UI.FGroupName.Text.Trim()
    $existing = $UI.FExisting.SelectedItem
    $smtp = if ($UI.FSmtpLocal.Text.Trim() -and $UI.FDomain.SelectedItem) { "$($UI.FSmtpLocal.Text.Trim())@$($UI.FDomain.SelectedItem)" } else { '' }
    $description = $UI.FDescription.Text.Trim()
    if (-not $description) { $description = if ($isNew) { $groupName } elseif ($existing) { $existing.Name } else { '' } }
    [pscustomobject]@{
        IsNew       = $isNew
        AppId       = $UI.FAppId.Text.Trim()
        Description = $description
        AccessRight = if ($UI.FDeny.IsChecked) { 'DenyAccess' } else { 'RestrictAccess' }
        GroupName   = $groupName
        Alias       = $UI.FAlias.Text.Trim()
        Smtp        = $smtp
        Hide        = [bool]$UI.FHide.IsChecked
        Existing    = $existing
        ScopeName   = if ($isNew) { $groupName } elseif ($existing) { $existing.Name } else { '' }
    }
}

function Update-PolicyPreview {
    if (-not $UI.FPreview) { return }
    $v = Get-PolicyFormValues
    $appId = if ($v.AppId) { $v.AppId } else { '<ID d''application>' }
    $lines = @()
    if ($v.IsNew) {
        $name = if ($v.GroupName) { $v.GroupName } else { '<nom du groupe>' }
        $alias = if ($v.Alias) { $v.Alias } else { '<alias>' }
        $scope = if ($v.Smtp) { $v.Smtp } else { '<adresse du groupe>' }
        $lines += "New-DistributionGroup -Name `"$name`" -Alias `"$alias`" -Type `"Security`" -PrimarySmtpAddress `"$scope`""
        if ($v.Hide) { $lines += "Set-DistributionGroup -Identity `"$scope`" -HiddenFromAddressListsEnabled `$true" }
    }
    else {
        $scope = if ($v.Existing) { $v.Existing.PrimarySmtpAddress } else { '<groupe existant>' }
        $lines += "Get-Recipient -Identity `"$scope`"    # vérifie IsValidSecurityPrincipal"
    }
    $description = if ($v.Description) { $v.Description } else { '<description>' }
    $lines += "New-ApplicationAccessPolicy -AppId `"$appId`" -PolicyScopeGroupId `"$scope`" -AccessRight `"$($v.AccessRight)`" -Description `"$description`""
    $UI.FPreview.Text = $lines -join "`n"
}

function Test-AppIdFormat([string]$Value) {
    $Value -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
}

function Test-PolicyForm($Values) {
    $valid = $true
    if (-not $Values.AppId) {
        Set-FieldError $UI.FAppId $UI.FAppIdError "Collez l'ID d'application (client) de l'application Entra."
        $valid = $false
    }
    elseif (-not (Test-AppIdFormat $Values.AppId)) {
        Set-FieldError $UI.FAppId $UI.FAppIdError "Cet ID n'a pas le format attendu (8-4-4-4-12 caractères hexadécimaux). Copiez-le depuis la page Vue d'ensemble de l'application."
        $valid = $false
    }
    if ($Values.IsNew) {
        if (-not $Values.GroupName) {
            Set-FieldError $UI.FGroupName $UI.FGroupNameError 'Donnez un nom au groupe, par exemple ACL_MonApplication_BoitesPartagees.'
            $valid = $false
        }
        $aliasProblem = $null
        if (-not $Values.Alias) { $aliasProblem = "Renseignez l'alias du groupe." }
        elseif ($Values.Alias -notmatch '^[A-Za-z0-9._-]+$') { $aliasProblem = "L'alias ne peut contenir que des lettres sans accent, des chiffres, des points, des tirets et des traits de soulignement." }
        elseif (-not $UI.FSmtpLocal.Text.Trim()) { $aliasProblem = "Renseignez l'adresse e-mail du groupe." }
        elseif ($UI.FSmtpLocal.Text.Trim() -notmatch '^[A-Za-z0-9._-]+$') { $aliasProblem = "L'adresse ne peut contenir que des lettres sans accent, des chiffres, des points, des tirets et des traits de soulignement." }
        elseif (-not $UI.FDomain.SelectedItem) { $aliasProblem = "Choisissez le domaine de l'adresse." }
        if ($aliasProblem) {
            $UI.FAliasError.Text = $aliasProblem
            Show-El $UI.FAliasError $true
            $valid = $false
        }
    }
    elseif (-not $Values.Existing) {
        $UI.FErrorText.Text = 'Choisissez un groupe de sécurité existant, ou passez sur « Créer un groupe ».'
        Show-El $UI.FError $true
        $valid = $false
    }
    if ($valid -and $Values.ScopeName) {
        $duplicate = @($App.Policies | Where-Object { $_.AppId -eq $Values.AppId -and $_.ScopeName -eq $Values.ScopeName }).Count
        if ($duplicate) {
            $UI.FErrorText.Text = "Cette application a déjà une politique sur le groupe « $($Values.ScopeName) ». Sélectionnez-la dans la liste pour gérer ses boîtes."
            Show-El $UI.FError $true
            $valid = $false
        }
    }
    $valid
}

function Submit-PolicyForm {
    Show-El $UI.FError $false
    $v = Get-PolicyFormValues
    if (-not (Test-PolicyForm $v)) { return }
    $arguments = @{
        AppId       = $v.AppId
        Description = $v.Description
        AccessRight = $v.AccessRight
        GroupMode   = if ($v.IsNew) { 'New' } else { 'Existing' }
    }
    if ($v.IsNew) {
        $arguments.GroupName = $v.GroupName
        $arguments.Alias = $v.Alias
        $arguments.PrimarySmtpAddress = $v.Smtp
        $arguments.HideFromAddressLists = $v.Hide
    }
    else {
        $arguments.ExistingGroup = $v.Existing.PrimarySmtpAddress
    }
    $UI.FSubmitBtn.IsEnabled = $false
    $UI.FSubmitBtn.Content = 'Création…'
    $UI.FCancelBtn.IsEnabled = $false
    Invoke-Backend -Name 'New-AclPolicy' -Arguments $arguments -Context @{ AppId = $v.AppId; ScopeName = $v.ScopeName; IsNew = $v.IsNew } `
        -Busy "Création de la politique d'accès…" -OnDone {
        param($r, $ctx)
        $UI.FSubmitBtn.IsEnabled = $true
        $UI.FSubmitBtn.Content = 'Créer la politique'
        $UI.FCancelBtn.IsEnabled = $true
        if (-not $r.Ok) {
            $UI.FErrorText.Text = $r.Error
            Show-El $UI.FError $true
            Set-Status "La politique n'a pas été créée." 'error'
            return
        }
        $scopeName = if ($r.Data.ScopeName) { $r.Data.ScopeName } else { $ctx.ScopeName }
        $App.FormOpen = $false
        $App.OpenAddAfterLoad = $true
        Set-Status "Politique créée sur le groupe $scopeName. Ajoutez maintenant les boîtes concernées." 'success'
        Update-PolicyList -SelectMatch @{ AppId = $ctx.AppId; ScopeName = $scopeName }
    }
}
#endregion

#region ---------- Confirmation ----------
function Show-Confirm {
    param([string]$Title, [string]$Body, [string[]]$Items, [string]$OkText, [string]$TypeToConfirm, [scriptblock]$OnConfirm, $Context)
    $UI.ConfirmTitle.Text = $Title
    $UI.ConfirmBody.Text = $Body
    if ($Items) {
        $shown = @($Items | Select-Object -First 8)
        $text = $shown -join "`n"
        if ($Items.Count -gt 8) { $text += "`n… et $($Items.Count - 8) autre(s)" }
        $UI.ConfirmList.Text = $text
        Show-El $UI.ConfirmListBox $true
    }
    else { Show-El $UI.ConfirmListBox $false }
    $UI.ConfirmOkBtn.Content = $OkText
    $App.Confirm = @{ OnConfirm = $OnConfirm; Context = $Context; Type = $TypeToConfirm }
    if ($TypeToConfirm) {
        $UI.ConfirmTypeLabel.Text = "Pour confirmer, tapez $TypeToConfirm"
        $UI.ConfirmTypeBox.Text = ''
        Show-El $UI.ConfirmTypePanel $true
        $UI.ConfirmOkBtn.IsEnabled = $false
    }
    else {
        Show-El $UI.ConfirmTypePanel $false
        $UI.ConfirmOkBtn.IsEnabled = $true
    }
    $UI.MainView.IsEnabled = $false
    Show-El $UI.Overlay $true
    if ($TypeToConfirm) { [void]$UI.ConfirmTypeBox.Focus() } else { [void]$UI.ConfirmCancelBtn.Focus() }
}

function Close-Confirm([bool]$Accepted) {
    $pending = $App.Confirm
    $App.Confirm = $null
    Show-El $UI.Overlay $false
    $UI.MainView.IsEnabled = $true
    if ($Accepted -and $pending) { & $pending.OnConfirm $pending.Context }
}
#endregion

#region ---------- Câblage des événements ----------
$UI.ConnectBtn.Add_Click({ Start-Connect })
$UI.UpnBox.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Start-Connect } })
$UI.UpnBox.Add_TextChanged({ if ($UI.UpnBox.Tag) { Set-FieldError $UI.UpnBox $UI.UpnError $null } })
$UI.InstallBtn.Add_Click({ Install-ExchangeModule })
$UI.DisconnectBtn.Add_Click({
        Invoke-Backend -Name 'Disconnect-AclTenant' -Busy 'Déconnexion…' -OnDone {
            param($r)
            Reset-Session
            Set-Status "Déconnecté d'Exchange Online." 'info'
        }
    })

$UI.RefreshBtn.Add_Click({ Update-PolicyList -SelectIdentity $(if ($App.Selected) { $App.Selected.Identity }) })
$UI.PolicyRetryBtn.Add_Click({ Update-PolicyList })
$UI.NewPolicyBtn.Add_Click({ Open-PolicyForm })
$UI.EmptyCreateBtn.Add_Click({ Open-PolicyForm })
$UI.PolicyList.Add_SelectionChanged({
        $item = $UI.PolicyList.SelectedItem
        if ($item) { Show-Policy $item }
    })

$UI.CopyAppIdBtn.Add_Click({
        if ($App.Selected) {
            [System.Windows.Clipboard]::SetText($App.Selected.AppId)
            Set-Status "ID d'application copié dans le presse-papiers." 'success'
        }
    })
$UI.DeletePolicyBtn.Add_Click({ Start-DeletePolicy })

$UI.MemberFilter.Add_TextChanged({ if ($App.Scope) { Show-Members } })
$UI.MembersGrid.Add_SelectionChanged({ Update-MemberButtons })
$UI.MembersGrid.Add_PreviewKeyDown({ param($s, $e) if ($e.Key -eq 'Delete' -and $UI.RemoveBtn.IsEnabled) { $e.Handled = $true; Start-RemoveMembers } })
$UI.RemoveBtn.Add_Click({ Start-RemoveMembers })
$UI.TestBtn.Add_Click({ Start-AccessTest })
$UI.AddBtn.Add_Click({ Open-AddPanel })
$UI.MembersRetryBtn.Add_Click({ Update-MemberList })
$UI.MembersEmptyBtn.Add_Click({
        if ($App.EmptyAction -eq 'clear') { $UI.MemberFilter.Text = '' } else { Open-AddPanel }
    })
$UI.AdhocBtn.Add_Click({ Start-AdhocTest })
$UI.AdhocBox.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Start-AdhocTest } })

$UI.AddCloseBtn.Add_Click({ Show-El $UI.AddPanel $false; $App.SearchSeq++; Update-EmptyAction })
$UI.AddSearchBtn.Add_Click({ Start-MailboxSearch })
$UI.AddRetryBtn.Add_Click({ Start-MailboxSearch })
$UI.AddSearchBox.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { Start-MailboxSearch } })
foreach ($segment in @($UI.KindShared, $UI.KindUser, $UI.KindAll)) { $segment.Add_Checked({ Start-MailboxSearch }) }
$UI.AddResults.Add_SelectionChanged({ Update-AddSelection })
$UI.AddConfirmBtn.Add_Click({ Start-AddMembers })

$UI.FAppId.Add_TextChanged({ if ($UI.FAppId.Tag) { Set-FieldError $UI.FAppId $UI.FAppIdError $null }; Update-PolicyPreview })
$UI.FAppId.Add_LostKeyboardFocus({
        $value = $UI.FAppId.Text.Trim()
        if ($value -and -not (Test-AppIdFormat $value)) {
            Set-FieldError $UI.FAppId $UI.FAppIdError "Cet ID n'a pas le format attendu (8-4-4-4-12 caractères hexadécimaux)."
        }
    })
$UI.FDescription.Add_TextChanged({ if (-not $App.Form.Suppress) { $App.Form.DescTouched = $true }; Update-PolicyPreview })
$UI.FGroupName.Add_TextChanged({
        if ($UI.FGroupName.Tag) { Set-FieldError $UI.FGroupName $UI.FGroupNameError $null }
        if ($App.Form.Suppress) { return }
        $App.Form.Suppress = $true
        if (-not $App.Form.AliasTouched -or -not $App.Form.SmtpTouched) { Show-El $UI.FAliasError $false }
        $alias = ConvertTo-Alias $UI.FGroupName.Text
        if (-not $App.Form.AliasTouched) { $UI.FAlias.Text = $alias }
        if (-not $App.Form.SmtpTouched) { $UI.FSmtpLocal.Text = $alias }
        if (-not $App.Form.DescTouched) { $UI.FDescription.Text = $UI.FGroupName.Text.Trim() }
        $App.Form.Suppress = $false
        Update-PolicyPreview
    })
$UI.FAlias.Add_TextChanged({ if (-not $App.Form.Suppress) { $App.Form.AliasTouched = $true; Show-El $UI.FAliasError $false }; Update-PolicyPreview })
$UI.FSmtpLocal.Add_TextChanged({ if (-not $App.Form.Suppress) { $App.Form.SmtpTouched = $true; Show-El $UI.FAliasError $false }; Update-PolicyPreview })
$UI.FDomain.Add_SelectionChanged({ Update-PolicyPreview })
$UI.FHide.Add_Click({ Update-PolicyPreview })
$UI.FGroupNew.Add_Checked({ Update-GroupModeView })
$UI.FGroupExisting.Add_Checked({ Update-GroupModeView })
$UI.FExisting.Add_SelectionChanged({ Show-El $UI.FError $false; Update-PolicyPreview })
$UI.FExisting.Add_DropDownOpened({ if (-not $App.Form.GroupsLoaded -and -not $App.Form.GroupsLoading) { Update-GroupChoices } })
$UI.FRestrict.Add_Checked({ Update-PolicyPreview })
$UI.FDeny.Add_Checked({ Update-PolicyPreview })
$UI.FCancelBtn.Add_Click({ Close-PolicyForm })
$UI.FSubmitBtn.Add_Click({ Submit-PolicyForm })

$UI.ConfirmCancelBtn.Add_Click({ Close-Confirm $false })
$UI.ConfirmOkBtn.Add_Click({ Close-Confirm $true })
$UI.ConfirmTypeBox.Add_TextChanged({
        if ($App.Confirm -and $App.Confirm.Type) { $UI.ConfirmOkBtn.IsEnabled = ($UI.ConfirmTypeBox.Text.Trim() -eq $App.Confirm.Type) }
    })

$UI.ToggleLogBtn.Add_Click({ Show-Log (-not $App.LogVisible) })
$UI.CopyLogBtn.Add_Click({
        if ($UI.LogBox.Text) {
            [System.Windows.Clipboard]::SetText($UI.LogBox.Text)
            Set-Status 'Journal copié dans le presse-papiers.' 'success'
        }
    })
$UI.ClearLogBtn.Add_Click({ $UI.LogBox.Clear(); $App.LogCount = 0; Update-LogToggle })

$Window.Add_PreviewKeyDown({
        param($s, $e)
        if ($UI.Overlay.Visibility -eq 'Visible') {
            if ($e.Key -eq 'Escape') { $e.Handled = $true; Close-Confirm $false }
            return
        }
        if ($e.Key -eq 'F5' -and $App.Session) {
            $e.Handled = $true
            Update-PolicyList -SelectIdentity $(if ($App.Selected) { $App.Selected.Identity })
        }
    })

$Window.Add_Loaded({ Initialize-Environment })
$Window.Add_Closing({
        $App.Timer.Stop()
        if ($App.Current) {
            try { [void]$App.Current.PS.BeginStop($null, $null) } catch { }
        }
        elseif ($App.Session -and -not $App.Demo) {
            try {
                $ps = [powershell]::Create()
                $ps.Runspace = $App.Runspace
                [void]$ps.AddCommand('Disconnect-ExchangeOnline').AddParameter('Confirm', $false)
                $handle = $ps.BeginInvoke()
                [void]$handle.AsyncWaitHandle.WaitOne(5000)
            }
            catch { }
        }
    })
$Window.Dispatcher.Add_UnhandledException({
        param($s, $e)
        try {
            Write-Log ("✕ Erreur interne : " + $e.Exception.Message) 'err'
            Set-Status 'Une erreur interne est survenue (détails dans le journal).' 'error'
        }
        catch { }
        $e.Handled = $true
    })
#endregion

#region ---------- Démarrage ----------
if ($App.Demo) {
    Show-El $UI.DemoBadge $true
    $Window.Title += ' — démo'
}
Update-Header
Update-LogToggle
Set-View 'connect'
Start-Worker
$App.Timer.Start()

$ErrorActionPreference = 'Continue'
$script:WindowOpened = $true
[void]$Window.ShowDialog()

try { $App.Runspace.CloseAsync() } catch { }
#endregion
