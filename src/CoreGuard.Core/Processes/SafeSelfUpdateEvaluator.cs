using CoreGuard.Core.Models;

namespace CoreGuard.Core.Processes;

/// <summary>
/// Pre-baseline or already-trusted signed app reference used by <see cref="SafeSelfUpdateEvaluator"/>.
/// </summary>
public sealed record KnownSignedAppSnapshot(
    IReadOnlySet<string> PreBaselineMsixPfns,
    IReadOnlyDictionary<string, string> PreBaselineFolderSignerCns,
    IReadOnlySet<string> PreBaselineSignerAndProductKeys);

/// <summary>
/// Pure deterministic evaluator for all 5 Safe Self-Update channels (Decision 8):
/// 1) MSIX Store same PFN in WindowsApps with verified AppxSignature.p7x + BlockMap
/// 2) In-place / versioned folder update inside trusted or pre-baseline InstallFolder (incl. signer-pinned LocalAppData/AppData) with exact same SignerCn
/// 3) Cross-folder Squirrel/AppData update with exact same SignerCn + non-generic ProductName (outside drop zones, zero download mark)
/// 4) Temp-staged updater helper with verified (ParentPid, ParentCreateTimeUtc) non-shell/non-browser/non-archiver trusted signed app + same SignerCn (+ ProductName for mega-publishers)
/// 5) Windows Update MS-signed %SystemRoot% &amp; WHQL/OEM DriverStore
/// </summary>
public static class SafeSelfUpdateEvaluator
{
    public static SafeSelfUpdateChannel Evaluate(
        ProcessInspectionInfo proc,
        PolicyConfiguration config,
        KnownSignedAppSnapshot? preBaseline = null)
    {
        // Safe Self-Update ONLY applies to cryptographically Valid signatures with clean canonical paths and no external hardlinks.
        if (proc.EffectiveSignatureStatus != SignatureVerificationStatus.Valid ||
            proc.PathResolutionFailed ||
            proc.HasExternalHardlink ||
            string.IsNullOrWhiteSpace(proc.ExecutablePath))
        {
            return SafeSelfUpdateChannel.None;
        }

        var norm = AppGroupKeyBuilder.NormalizePath(proc.ExecutablePath);
        if (norm.StartsWith(@"\\", StringComparison.Ordinal) ||
            proc.DriveKind is ProcessDriveKind.Removable or ProcessDriveKind.Remote or ProcessDriveKind.CdRom or ProcessDriveKind.RamDisk)
        {
            return SafeSelfUpdateChannel.None;
        }

        var signerCn = AppGroupKeyBuilder.ExtractSignerCommonName(proc.AuthenticodeSigner);
        if (string.IsNullOrWhiteSpace(signerCn))
        {
            return SafeSelfUpdateChannel.None;
        }

        // Channel 5: Windows Update MS-signed %SystemRoot% or canonical OS-drive WHQL/OEM signed DriverStore
        if (ProcessPolicyEvaluator.IsWindowsSystemExecutablePath(norm) &&
            ProcessPolicyEvaluator.IsMicrosoftSigner(signerCn))
        {
            return SafeSelfUpdateChannel.WindowsUpdateOrDriverStore;
        }

        if (ProcessPolicyEvaluator.IsCanonicalDriverStorePath(norm) &&
            ProcessPolicyEvaluator.IsTrustedDriverStoreSigner(signerCn))
        {
            return SafeSelfUpdateChannel.WindowsUpdateOrDriverStore;
        }

        // Channel 1: MSIX Store same PFN in canonical OS-volume %ProgramFiles%\WindowsApps\
        if (ProcessPolicyEvaluator.IsCanonicalWindowsAppsPath(norm))
        {
            var pfn = AppGroupKeyBuilder.TryResolvePackageFamilyName(proc.PackageFamilyName, norm);
            if (!string.IsNullOrWhiteSpace(pfn))
            {
                var knownPfn =
                    (preBaseline?.PreBaselineMsixPfns.Contains(pfn) == true) ||
                    config.AppBlocker.AppTrustRules.Any(r =>
                        r.Scope == AppTrustScope.MsixPackage &&
                        string.Equals(r.CanonicalKey, $"msix:{pfn}", StringComparison.OrdinalIgnoreCase));
                if (knownPfn)
                {
                    return SafeSelfUpdateChannel.MsixStoreSamePfn;
                }
            }
        }

        var isDropZone = ProcessPolicyEvaluator.IsHighRiskDropZonePath(norm);

        // Channel 4: Temp-staged updater helper spawned by verified live trusted non-launcher signed parent.
        // Reject internet-marked (ZoneId >= 3) files, Downloads/Desktop/Public drops, and general-purpose launchers.
        if (proc.ParentIsTrustedSignedApp &&
            !(proc.MotwZoneId >= 3) &&
            !IsNonTempUserDropPath(norm) &&
            !string.IsNullOrWhiteSpace(proc.ParentSignerCn) &&
            !AppGroupKeyBuilder.IsGeneralPurposeLauncher(null, proc.ParentExecutablePath) &&
            !AppGroupKeyBuilder.IsGeneralPurposeLauncher(proc.ProcessName, norm))
        {
            var parentSignerCn = AppGroupKeyBuilder.ExtractSignerCommonName(proc.ParentSignerCn);
            if (!string.IsNullOrWhiteSpace(parentSignerCn) &&
                string.Equals(signerCn, parentSignerCn, StringComparison.OrdinalIgnoreCase))
            {
                if (!AppGroupKeyBuilder.IsMegaPublisher(signerCn))
                {
                    return SafeSelfUpdateChannel.TempStagedTrustedParentSameSigner;
                }

                // Mega-publishers additionally require matching non-generic ProductName to prevent cross-product jumps.
                var procProd = proc.ProductName?.Trim();
                var parentProd = proc.ParentProductName?.Trim();
                if (!string.IsNullOrWhiteSpace(procProd) &&
                    !string.IsNullOrWhiteSpace(parentProd) &&
                    !AppGroupKeyBuilder.IsGenericProductName(procProd) &&
                    string.Equals(procProd, parentProd, StringComparison.OrdinalIgnoreCase))
                {
                    return SafeSelfUpdateChannel.TempStagedTrustedParentSameSigner;
                }
            }
        }

        // Channels 2 & 3 NEVER apply to High-Risk drop zones (Downloads, Desktop, Temp, Public, writable SystemRoot)
        // or freshly downloaded browser binaries carrying ZoneId >= 3!
        if (isDropZone || proc.MotwZoneId >= 3)
        {
            return SafeSelfUpdateChannel.None;
        }

        // Channel 2: In-place / versioned folder update inside trusted or pre-baseline app folder with exact same SignerCn
        var appFolderRoot = AppGroupKeyBuilder.TryGetSelfUpdateAppFolderRoot(norm);
        if (!string.IsNullOrWhiteSpace(appFolderRoot))
        {
            if (preBaseline is not null &&
                preBaseline.PreBaselineFolderSignerCns.TryGetValue(appFolderRoot, out var expectedSigner) &&
                string.Equals(signerCn, expectedSigner, StringComparison.OrdinalIgnoreCase) &&
                AllHardlinksInsideFolder(proc.HardlinkPaths, appFolderRoot))
            {
                return SafeSelfUpdateChannel.InPlaceFolderSameSigner;
            }

            foreach (var rule in config.AppBlocker.AppTrustRules)
            {
                if (rule.Scope == AppTrustScope.InstallFolder &&
                    !string.IsNullOrWhiteSpace(rule.PinnedSignerCn) &&
                    string.Equals(rule.PinnedSignerCn.Trim(), signerCn, StringComparison.OrdinalIgnoreCase))
                {
                    var ruleFolder = AppGroupKeyBuilder.NormalizePath(rule.Value).TrimEnd('\\');
                    if ((appFolderRoot.Equals(ruleFolder, StringComparison.OrdinalIgnoreCase) ||
                         norm.StartsWith(ruleFolder + @"\", StringComparison.OrdinalIgnoreCase)) &&
                        AllHardlinksInsideFolder(proc.HardlinkPaths, ruleFolder))
                    {
                        return SafeSelfUpdateChannel.InPlaceFolderSameSigner;
                    }
                }
            }
        }

        // Channel 3: Cross-folder Squirrel / AppData update with exact same SignerCn + non-generic ProductName
        var productName = proc.ProductName?.Trim();
        if (!string.IsNullOrWhiteSpace(productName) && !AppGroupKeyBuilder.IsGenericProductName(productName))
        {
            var pubProdKey = $"{signerCn}|{productName}";
            if (preBaseline?.PreBaselineSignerAndProductKeys.Contains(pubProdKey) == true ||
                config.AppBlocker.AppTrustRules.Any(r =>
                    r.Scope == AppTrustScope.PublisherAndProduct &&
                    string.Equals(r.CanonicalKey, $"pubprod:{pubProdKey}", StringComparison.OrdinalIgnoreCase)))
            {
                return SafeSelfUpdateChannel.CrossFolderSquirrelSamePublisherProduct;
            }
        }

        return SafeSelfUpdateChannel.None;
    }

    private static bool IsNonTempUserDropPath(string normPath) =>
        normPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
        normPath.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) ||
        normPath.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase);

    private static bool AllHardlinksInsideFolder(IReadOnlyList<string>? hardlinks, string folderRoot)
    {
        if (hardlinks is not { Count: > 1 })
        {
            return true;
        }

        var prefix = folderRoot.TrimEnd('\\') + @"\";
        foreach (var link in hardlinks)
        {
            var normLink = AppGroupKeyBuilder.NormalizePath(link);
            if (!normLink.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }
}
