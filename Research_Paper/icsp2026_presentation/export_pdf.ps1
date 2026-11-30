# Export the deck to PDF with PowerPoint (for review and as a backup copy for the venue).
param([string]$Deck = "$PSScriptRoot\ICSP2026_Finding_What_to_Migrate.pptx")
$pdf = [IO.Path]::ChangeExtension($Deck, ".pdf")
$app = New-Object -ComObject PowerPoint.Application
try {
  $p = $app.Presentations.Open($Deck, $true, $false, $false)  # read-only, no window
  $p.SaveAs($pdf, 32)                                          # 32 = ppSaveAsPDF
  $p.Close()
  "wrote $pdf"
} finally { $app.Quit() }
