namespace CoreGuard.Core.Engine;

/// Pure cross-platform helpers for sampling visible browser webpage text,
/// prioritizing newest chat/feed children, and caching unchanged page fingerprints.
public static class BrowserWebContentSampler
{
    public const int DefaultMaxChars = 24_576;

    /// Preserves newest bottom text (tail), middle pane text, and top header text when a page exceeds maxChars.
    public static string SampleVisibleText(string? rawText, int maxChars = DefaultMaxChars)
    {
        if (maxChars <= 0 || string.IsNullOrWhiteSpace(rawText))
        {
            return string.Empty;
        }

        var trimmed = rawText.Trim();
        if (trimmed.Length <= maxChars)
        {
            return trimmed;
        }

        var tailBudget = Math.Max(1, maxChars / 2);
        var middleBudget = Math.Max(0, maxChars / 4);
        var headBudget = Math.Max(0, maxChars - tailBudget - middleBudget);

        var tailStart = Math.Max(0, trimmed.Length - tailBudget);
        var tail = trimmed[tailStart..].Trim();

        var parts = new List<string>(3);
        if (!string.IsNullOrEmpty(tail))
        {
            parts.Add(tail);
        }

        if (middleBudget > 0)
        {
            var midStart = Math.Max(0, (trimmed.Length - middleBudget) / 2);
            var midLen = Math.Min(middleBudget, Math.Max(0, tailStart - midStart));
            if (midLen > 0)
            {
                var middle = trimmed.Substring(midStart, midLen).Trim();
                if (!string.IsNullOrEmpty(middle))
                {
                    parts.Add(middle);
                }
            }
        }

        if (headBudget > 0 && tailStart > 0)
        {
            var headLen = Math.Min(headBudget, tailStart);
            var head = trimmed[..headLen].Trim();
            if (!string.IsNullOrEmpty(head))
            {
                parts.Add(head);
            }
        }

        var combined = string.Join('\n', parts);
        return combined.Length > maxChars ? combined[..maxChars] : combined;
    }

    /// Combines document head and tail text cleanly without duplicating short documents, prioritizing newest tail text first.
    public static string CombineHeadAndTail(string? head, string? tail, int maxChars = DefaultMaxChars)
    {
        if (maxChars <= 0)
        {
            return string.Empty;
        }

        var cleanHead = string.IsNullOrWhiteSpace(head) ? string.Empty : head.Trim();
        var cleanTail = string.IsNullOrWhiteSpace(tail) ? string.Empty : tail.Trim();

        if (cleanHead.Length == 0 && cleanTail.Length == 0)
        {
            return string.Empty;
        }
        if (cleanTail.Length == 0)
        {
            return cleanHead.Length > maxChars ? cleanHead[..maxChars] : cleanHead;
        }
        if (cleanHead.Length == 0)
        {
            return cleanTail.Length > maxChars ? cleanTail[..maxChars] : cleanTail;
        }
        if (string.Equals(cleanHead, cleanTail, StringComparison.Ordinal) ||
            cleanHead.Contains(cleanTail, StringComparison.Ordinal))
        {
            return cleanHead.Length > maxChars ? cleanHead[..maxChars] : cleanHead;
        }
        if (cleanTail.Contains(cleanHead, StringComparison.Ordinal))
        {
            return cleanTail.Length > maxChars ? cleanTail[..maxChars] : cleanTail;
        }

        var tailBudget = Math.Min(cleanTail.Length, Math.Max(1, maxChars / 2));
        var tailSlice = cleanTail.Length > tailBudget
            ? cleanTail[(cleanTail.Length - tailBudget)..]
            : cleanTail;
        var remaining = maxChars - tailSlice.Length - 1;
        if (remaining <= 0)
        {
            return tailSlice.Length > maxChars ? tailSlice[..maxChars] : tailSlice;
        }

        var headSlice = cleanHead.Length > remaining ? cleanHead[..remaining] : cleanHead;
        return $"{tailSlice}\n{headSlice}";
    }

    /// Selects child indices prioritizing newest (bottom/tail) items first so deep chat panes are never starved by old history.
    public static IReadOnlyList<int> SelectBalancedChildIndices(int count, int maxTotal = 80, int tailBias = 50)
    {
        if (count <= 0 || maxTotal <= 0)
        {
            return Array.Empty<int>();
        }

        if (count <= maxTotal)
        {
            var all = new int[count];
            for (var i = 0; i < count; i++)
            {
                all[i] = i;
            }
            return all;
        }

        var clampedTail = Math.Min(Math.Max(0, tailBias), maxTotal);
        var tailStart = Math.Max(0, count - clampedTail);
        var headCount = Math.Min(tailStart, maxTotal - (count - tailStart));

        var result = new List<int>(Math.Min(count, maxTotal));
        for (var i = count - 1; i >= tailStart; i--)
        {
            result.Add(i);
        }
        for (var i = 0; i < headCount; i++)
        {
            result.Add(i);
        }
        return result;
    }

    /// Computes a deterministic 64-bit FNV-1a fingerprint over the browser URL and sampled visible webpage text.
    public static ulong ComputeFingerprint(string? url, string? visiblePageText)
    {
        const ulong fnvOffset = 14_695_981_039_346_656_037UL;
        const ulong fnvPrime = 1_099_511_628_211UL;
        var hash = fnvOffset;

        void Mix(string? value)
        {
            if (!string.IsNullOrEmpty(value))
            {
                foreach (var ch in value)
                {
                    hash ^= (byte)(ch & 0xFF);
                    hash *= fnvPrime;
                    hash ^= (byte)(ch >> 8);
                    hash *= fnvPrime;
                }
            }

            hash ^= 0x1F;
            hash *= fnvPrime;
        }

        Mix(url);
        Mix(visiblePageText);
        return hash;
    }

    /// Returns true when the control's Value/Text pattern should be read for visible keyword scanning.
    /// Non-input controls (Text, ListItem, Group, etc.) are always read; editable inputs are gated by <paramref name="includeTextInputValues"/>.
    public static bool ShouldCollectNodeValueForControlType(int controlTypeId, bool includeTextInputValues) =>
        includeTextInputValues || controlTypeId is not (50004 or 50003 or 50030);

    /// Returns true for pure UI chrome containers that should be skipped during native chat/window text walks.
    public static bool IsSkippableNativeChromeControlType(int controlTypeId) =>
        controlTypeId is 50009 or 50010 or 50014 or 50022 or 50037;
}
