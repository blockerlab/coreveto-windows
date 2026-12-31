// SPDX-License-Identifier: Apache-2.0
// Optional Tier 2 on-device AI hook for Copilot+ Windows PCs (Phi Silica via Windows AI Foundry).
// Lives strictly in CoreGuard.Agent (user session) — never in Session 0 CoreGuard.Service.
// Loaded lazily via reflection so builds stay 100% portable with zero extra NuGet/WinAppSDK weights.
// Fails closed (returns null) when unavailable, timed out, or unparseable.

using System.Collections.Concurrent;
using System.Reflection;
using CoreGuard.Core.Engine;

namespace CoreGuard.Agent;

internal sealed class WindowsBrainTier2
{
    private const int MaxCacheEntries = 200;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(30);

    private readonly Lock _cacheLock = new();
    private readonly Dictionary<string, (ContextBrainVerdict Verdict, DateTimeOffset RecordedAt)> _cache = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _lru = new();
    private readonly ConcurrentDictionary<string, Task<ContextBrainVerdict?>> _inFlight = new(StringComparer.Ordinal);

    private static readonly string[] CandidateLanguageModelTypes =
    [
        "Microsoft.Windows.AI.Text.LanguageModel, Microsoft.Windows.AI.Text",
        "Microsoft.Windows.AI.Generative.LanguageModel, Microsoft.Windows.AI.Generative"
    ];

    private static Type? ResolveLanguageModelType()
    {
        foreach (var typeName in CandidateLanguageModelTypes)
        {
            var resolved = Type.GetType(typeName, throwOnError: false);
            if (resolved is not null) return resolved;
        }
        return null;
    }

    public bool IsAvailable()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var lmType = ResolveLanguageModelType();
            if (lmType is null) return false;
            var getReady = lmType.GetMethod("GetReadyState", BindingFlags.Public | BindingFlags.Static);
            if (getReady is null) return false;
            var state = getReady.Invoke(null, null)?.ToString() ?? string.Empty;
            return string.Equals(state, "Ready", StringComparison.OrdinalIgnoreCase)
                || string.Equals(state, "Available", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public async Task<ContextBrainVerdict?> ClassifyBorderlineAsync(
        string processName,
        string? url,
        string title,
        string snippet,
        string matchedKeyword,
        IEnumerable<string>? strictTopics,
        IEnumerable<string>? allowedContextNotes,
        CancellationToken ct,
        TimeSpan? timeout = null)
    {
        var normStrict = ContextBrain.NormalizeBrainSet(strictTopics, 80, 30).OrderBy(s => s, StringComparer.Ordinal).ToArray();
        var normNotes = ContextBrain.NormalizeBrainSet(allowedContextNotes, 100, 20).OrderBy(s => s, StringComparer.Ordinal).ToArray();
        var key = BuildCacheKey(processName, url, title, snippet, matchedKeyword, normStrict, normNotes);

        if (TryReadCache(key, out var cached))
        {
            return cached;
        }

        if (!IsAvailable())
        {
            return null;
        }

        var prompt = BuildPrompt(processName, url, title, snippet, matchedKeyword, normStrict, normNotes);
        var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(2.5);
        var task = _inFlight.GetOrAdd(key, _ => RunWithTimeoutAsync(prompt, effectiveTimeout, ct));
        try
        {
            var result = await task.ConfigureAwait(false);
            if (result.HasValue)
            {
                WriteCache(key, result.Value);
            }
            return result;
        }
        finally
        {
            _inFlight.TryRemove(key, out _);
        }
    }

    private static string BuildCacheKey(
        string processName,
        string? url,
        string title,
        string snippet,
        string matchedKeyword,
        string[] strictTopics,
        string[] contextNotes)
    {
        var u = url ?? string.Empty;
        if (u.Length > 180) u = u[..180];
        var t = title.Length > 80 ? title[..80] : title;
        var s = snippet.Length > 120 ? snippet[..120] : snippet;
        return $"{processName.ToLowerInvariant()}|{u}|{t}|{matchedKeyword.ToLowerInvariant()}|{string.Join(',', strictTopics)}|{string.Join(',', contextNotes)}|{s}";
    }

    private bool TryReadCache(string key, out ContextBrainVerdict verdict)
    {
        lock (_cacheLock)
        {
            if (_cache.TryGetValue(key, out var entry))
            {
                if (DateTimeOffset.UtcNow - entry.RecordedAt <= CacheTtl)
                {
                    _lru.Remove(key);
                    _lru.AddLast(key);
                    verdict = entry.Verdict;
                    return true;
                }
                _cache.Remove(key);
                _lru.Remove(key);
            }
        }
        verdict = ContextBrainVerdict.Block;
        return false;
    }

    private void WriteCache(string key, ContextBrainVerdict verdict)
    {
        lock (_cacheLock)
        {
            _cache[key] = (verdict, DateTimeOffset.UtcNow);
            _lru.Remove(key);
            _lru.AddLast(key);
            while (_lru.Count > MaxCacheEntries && _lru.First is { } oldest)
            {
                _cache.Remove(oldest.Value);
                _lru.RemoveFirst();
            }
        }
    }

    private static string BuildPrompt(
        string processName,
        string? url,
        string title,
        string snippet,
        string matchedKeyword,
        string[] strictTopics,
        string[] contextNotes)
    {
        var lines = new List<string>
        {
            "You are a local privacy-preserving content safety classifier.",
            "Classify whether the following app/window content is sexually explicit/NSFW/adult (verdict: \"block\")",
            "or safe educational, medical, news, developer, or ordinary conversation (verdict: \"allow\").",
            "Respond ONLY with strict JSON: {\"verdict\":\"block\"|\"allow\",\"confidence\":0.0-1.0,\"reason\":\"short\"}"
        };
        if (strictTopics.Length > 0)
        {
            lines.Add($"User extra strict topics (MUST return \"block\" if content matches): {string.Join(", ", strictTopics.Take(20))}");
        }
        if (contextNotes.Length > 0)
        {
            lines.Add($"User study/work context notes (ONLY allow if genuinely non-explicit educational/work/medical; NEVER override sexually explicit/NSFW content): {string.Join("; ", contextNotes.Take(12))}");
        }
        lines.Add($"App: {(processName.Length > 80 ? processName[..80] : processName)}");
        if (!string.IsNullOrEmpty(url))
        {
            lines.Add($"URL: {(url.Length > 200 ? url[..200] : url)}");
        }
        lines.Add($"Title: {(title.Length > 140 ? title[..140] : title)}");
        lines.Add($"Matched: {(matchedKeyword.Length > 80 ? matchedKeyword[..80] : matchedKeyword)}");
        lines.Add($"Snippet: {(snippet.Length > 600 ? snippet[..600] : snippet)}");
        return string.Join('\n', lines);
    }

    private async Task<ContextBrainVerdict?> RunWithTimeoutAsync(string prompt, TimeSpan timeout, CancellationToken ct)
    {
        try
        {
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linkedCts.CancelAfter(timeout);

            var workTask = InvokePhiSilicaAsync(prompt, linkedCts.Token);
            var completed = await Task.WhenAny(workTask, Task.Delay(timeout, ct)).ConfigureAwait(false);
            if (completed != workTask)
            {
                return null;
            }
            var rawText = await workTask.ConfigureAwait(false);
            return ContextBrain.TryParseAiVerdictJson(rawText, out var verdict, out _, out _)
                ? verdict
                : null;
        }
        catch
        {
            return null;
        }
    }

    private readonly Lock _modelLock = new();
    private object? _cachedLanguageModel;
    private Type? _cachedLanguageModelType;

    private async Task<string?> InvokePhiSilicaAsync(string prompt, CancellationToken ct)
    {
        try
        {
            var lmType = ResolveLanguageModelType();
            if (lmType is null) return null;

            object? modelObj;
            lock (_modelLock)
            {
                modelObj = _cachedLanguageModelType == lmType ? _cachedLanguageModel : null;
            }
            if (modelObj is null)
            {
                var createAsync = lmType.GetMethod("CreateAsync", BindingFlags.Public | BindingFlags.Static, null, Type.EmptyTypes, null);
                if (createAsync is null) return null;
                modelObj = await UnwrapWinRtAsync(createAsync.Invoke(null, null), ct).ConfigureAwait(false);
                if (modelObj is null) return null;
                lock (_modelLock)
                {
                    if (_cachedLanguageModel is not null && _cachedLanguageModelType == lmType)
                    {
                        (modelObj as IDisposable)?.Dispose();
                        modelObj = _cachedLanguageModel;
                    }
                    else
                    {
                        (_cachedLanguageModel as IDisposable)?.Dispose();
                        _cachedLanguageModel = modelObj;
                        _cachedLanguageModelType = lmType;
                    }
                }
            }

            var genMethod = lmType.GetMethod("GenerateResponseAsync", BindingFlags.Public | BindingFlags.Instance, null, [typeof(string)], null);
            if (genMethod is null) return null;
            var respObj = await UnwrapWinRtAsync(genMethod.Invoke(modelObj, [prompt]), ct).ConfigureAwait(false);
            var textProp = respObj?.GetType().GetProperty("Text", BindingFlags.Public | BindingFlags.Instance);
            return textProp?.GetValue(respObj) as string;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<object?> UnwrapWinRtAsync(object? asyncObj, CancellationToken ct)
    {
        if (asyncObj is null) return null;
        if (asyncObj is Task t)
        {
            await t.WaitAsync(ct).ConfigureAwait(false);
            return t.GetType().GetProperty("Result")?.GetValue(t);
        }

        var type = asyncObj.GetType();
        var statusProp = type.GetProperty("Status", BindingFlags.Public | BindingFlags.Instance);
        var getResults = type.GetMethod("GetResults", BindingFlags.Public | BindingFlags.Instance);
        if (getResults is null) return null;

        // WinRT AsyncStatus enum: 0 = Started, 1 = Completed, 2 = Canceled, 3 = Error.
        // Never call GetResults() while Status == 0 (throws E_ILLEGAL_METHOD_CALL).
        if (statusProp is not null)
        {
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                var rawStatus = statusProp.GetValue(asyncObj);
                var statusInt = rawStatus is null ? 1 : Convert.ToInt32(rawStatus);
                if (statusInt == 1) break;
                if (statusInt != 0) return null;
                await Task.Delay(15, ct).ConfigureAwait(false);
            }
        }
        return getResults.Invoke(asyncObj, null);
    }
}
