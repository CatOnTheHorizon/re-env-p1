param(
  [string]$Pml = 'C:\pml\procmon_run.pml',
  [string]$Pmc = 'C:\pml\procmon_filter.pmc',
  [int]$Index = 0,
  [string]$Procmon = 'C:\Users\amst\Desktop\SysinternalsSuite\Procmon64.exe',
  [string]$StatusPath = 'C:\evidence\procmon_status.txt',
  [int]$TimeWidth = 190,
  [int]$OpWidth = 160,
  [int]$PathWidth = 600,
  [int]$DetailWidth = 380
)
$ErrorActionPreference = 'SilentlyContinue'
$ScriptPath = $MyInvocation.MyCommand.Path
$LogPath = $ScriptPath + '.log'
$DonePath = $ScriptPath + '.done'
function Log([string]$m) {
  ("{0} {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) | Out-File -FilePath $LogPath -Append -Encoding utf8
}
Log "START pml=$Pml pmc=$Pmc index=$Index"
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class PMCAP {
  public delegate bool EnumProc(IntPtr h, IntPtr l);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
  [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr l);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h, int id);
  [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, StringBuilder l);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, IntPtr e);
  public static IntPtr FindByClass(IntPtr parent, string cls) {
    IntPtr found = IntPtr.Zero;
    EnumChildWindows(parent, (h,l) => {
      var c = new StringBuilder(128); GetClassName(h,c,128);
      if (c.ToString() == cls) { found = h; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
"@
[PMCAP]::SetProcessDPIAware() | Out-Null
$nulls = [System.Management.Automation.Language.NullString]::Value

# Single-instance discipline: stale Procmon windows make FindWindow return the wrong one.
Get-Process Procmon64,Procmon -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 800
$argLine = '/OpenLog "' + $Pml + '" /LoadConfig "' + $Pmc + '" /NoConnect /AcceptEula'
Start-Process -FilePath $Procmon -ArgumentList $argLine
Log "LAUNCHED $Procmon $argLine"

$main = [IntPtr]::Zero
for ($i = 0; $i -lt 60; $i++) {
  Start-Sleep -Milliseconds 500
  $main = [PMCAP]::FindWindow('PROCMON_WINDOW_CLASS', $nulls)
  if ($main -ne [IntPtr]::Zero) { break }
}
Log "MAIN=$main"

# /LoadConfig opens the modal filter dialog before /OpenLog.  Confirm it, then wait.
$dlg = [IntPtr]::Zero
for ($i = 0; $i -lt 20; $i++) {
  Start-Sleep -Milliseconds 500
  $dlg = [PMCAP]::FindWindow('#32770', $nulls)
  if ($dlg -ne [IntPtr]::Zero) { break }
}
if ($dlg -ne [IntPtr]::Zero) {
  $ok = [PMCAP]::GetDlgItem($dlg, 1012)
  $r = New-Object PMCAP+RECT
  [PMCAP]::GetWindowRect($ok, [ref]$r) | Out-Null
  $x = [int](($r.Left + $r.Right) / 2); $y = [int](($r.Top + $r.Bottom) / 2)
  [PMCAP]::SetCursorPos($x, $y) | Out-Null
  [PMCAP]::mouse_event(0x0002, 0, 0, 0, [IntPtr]::Zero)
  [PMCAP]::mouse_event(0x0004, 0, 0, 0, [IntPtr]::Zero)
  [PMCAP]::SendMessage($ok, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
  Log ("FILTER_OK rect={0},{1},{2},{3} click={4},{5}" -f $r.Left,$r.Top,$r.Right,$r.Bottom,$x,$y)
}

$lv = [IntPtr]::Zero
$count = 0
for ($i = 0; $i -lt 120; $i++) {
  Start-Sleep -Milliseconds 500
  $lv = [PMCAP]::FindByClass($main, 'SysListView32')
  if ($lv -ne [IntPtr]::Zero) {
    $count = [int][PMCAP]::SendMessage($lv, 0x1004, [IntPtr]::Zero, [IntPtr]::Zero)
    if ($count -gt 0) { break }
  }
}
Log "AFTER_OK count=$count lv=$lv"

# Fallback: if the log did not load, open it through the File dialog.
if ($count -le 0) {
  Log "OPENLOG_FALLBACK"
  try { Set-Clipboard -Value $Pml } catch { }
  [PMCAP]::SetForegroundWindow($main) | Out-Null
  Start-Sleep -Milliseconds 500
  [System.Windows.Forms.SendKeys]::SendWait('^o')
  Start-Sleep -Seconds 2
  [System.Windows.Forms.SendKeys]::SendWait('^v')
  Start-Sleep -Milliseconds 400
  [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
  for ($i = 0; $i -lt 120; $i++) {
    Start-Sleep -Milliseconds 500
    $lv = [PMCAP]::FindByClass($main, 'SysListView32')
    if ($lv -ne [IntPtr]::Zero) {
      $count = [int][PMCAP]::SendMessage($lv, 0x1004, [IntPtr]::Zero, [IntPtr]::Zero)
      if ($count -gt 0) { break }
    }
  }
  Log "AFTER_FALLBACK count=$count lv=$lv"
}

# A hidden scheduled task can launch Procmon minimized (GetWindowRect=-32000...).
# Restore then maximize so captureScreen gets the list, not the desktop.
if ($main -ne [IntPtr]::Zero) {
  [PMCAP]::ShowWindow($main, 9) | Out-Null
  [PMCAP]::ShowWindow($main, 3) | Out-Null
  [PMCAP]::SetForegroundWindow($main) | Out-Null
  Start-Sleep -Milliseconds 800
  Log "WINDOW_RESTORED"
}

if ($lv -ne [IntPtr]::Zero -and $count -gt 0) {
  # Readable layout: hide Process/PID/Result, keep Time/Operation/Path/Detail.
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]0, [IntPtr]$TimeWidth) | Out-Null
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]1, [IntPtr]0) | Out-Null
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]2, [IntPtr]0) | Out-Null
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]3, [IntPtr]$OpWidth) | Out-Null
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]4, [IntPtr]$PathWidth) | Out-Null
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]5, [IntPtr]0) | Out-Null
  [PMCAP]::SendMessage($lv, 0x101E, [IntPtr]6, [IntPtr]$DetailWidth) | Out-Null
  if ($Index -ge $count) { $Index = $count - 1 }
  if ($Index -lt 0) { $Index = 0 }
  [PMCAP]::SendMessage($lv, 0x1013, [IntPtr]$Index, [IntPtr]1) | Out-Null
  Log "ENSURE index=$Index count=$count"
}

# Move the pointer off the list so captureScreen has no hover tooltip.
[PMCAP]::SetCursorPos(5, 5) | Out-Null
Start-Sleep -Milliseconds 500

$sb = [PMCAP]::FindByClass($main, 'msctls_statusbar32')
$status = ''
if ($sb -ne [IntPtr]::Zero) {
  $buf = New-Object System.Text.StringBuilder 512
  [PMCAP]::SendMessage($sb, 0x000D, [IntPtr]512, $buf) | Out-Null
  $status = $buf.ToString()
}
$wr = New-Object PMCAP+RECT
[PMCAP]::GetWindowRect($main, [ref]$wr) | Out-Null
@(
  "MAIN=$main",
  "LV=$lv",
  "COUNT=$count",
  "INDEX=$Index",
  "STATUS=$status",
  "WINDOW=$($wr.Left),$($wr.Top),$($wr.Right),$($wr.Bottom)"
) | Out-File -FilePath $StatusPath -Encoding utf8
Log "STATUS count=$count index=$Index status=$status"
Log "DONE"
'DONE' | Out-File -FilePath $DonePath -Encoding ascii
