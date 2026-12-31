using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using CoreGuard.Core.Models;

namespace CoreGuard.Core.Engine;

/// <summary>
/// Compiled keyword matcher with word-boundary, CamelCase-aware token splitting, URL percent/+ decoding,
/// ignored-keyword scrubbing, allowlist exemptions, and fuzzy fallback (multi-word ordered/reversed phrases
/// with Damerau-Levenshtein &lt;= 1 + single adjacent transposition on long words &gt;= 7 ASCII chars).
/// Matches CoreGuard for macOS (KeywordMatcher.swift).
/// </summary>
public sealed class CompiledKeywordMatcher
{
    private sealed record IndexedKeyword(string Keyword, string[] ExtraTokens);

    private sealed record IndexedPhrase(string Keyword, string[] OrderedTokens, bool AllowReversed);

    private readonly Dictionary<string, List<IndexedKeyword>> _keywordsByFirstToken = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _joinedPhraseToKeyword = new(StringComparer.Ordinal);
    private readonly List<string> _fallbackSymbolKeywords = [];
    private readonly Dictionary<string, List<IndexedPhrase>> _multiWordPhrasesByToken = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<string>> _longSingleWordsByTranspositionSig = new(StringComparer.Ordinal);
    private readonly List<Regex> _ignoredKeywordRegexes = [];
    private readonly List<string> _normalizedAllowedPatterns = [];
    private readonly bool _allowlistExemptsKeywords;

    public bool IsEmpty => _keywordsByFirstToken.Count == 0 && _fallbackSymbolKeywords.Count == 0;

    public CompiledKeywordMatcher(
        IEnumerable<string> blockedKeywords,
        IEnumerable<string>? ignoredKeywords = null,
        IEnumerable<string>? allowedWebPatterns = null,
        bool allowlistExemptsKeywords = true)
    {
        _allowlistExemptsKeywords = allowlistExemptsKeywords;

        var seenBlocked = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in blockedKeywords)
        {
            var cleaned = NormalizeUnicodeAndConfusables(raw).Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(cleaned) || !seenBlocked.Add(cleaned))
            {
                continue;
            }

            if (IsWordChar(cleaned[0]) && FirstWordToken(cleaned) is { } firstToken)
            {
                var allTokens = ExtractWordTokens(cleaned);
                allTokens.Remove(firstToken);
                if (!_keywordsByFirstToken.TryGetValue(firstToken, out var bucket))
                {
                    bucket = [];
                    _keywordsByFirstToken[firstToken] = bucket;
                }

                bucket.Add(new IndexedKeyword(cleaned, [.. allTokens]));

                var orderedTokens = ExtractOrderedWordTokens(cleaned);
                if (orderedTokens.Count is 2 or 3)
                {
                    var joined = string.Concat(orderedTokens);
                    if (joined.Length >= 9 && joined.All(char.IsLetterOrDigit))
                    {
                        _joinedPhraseToKeyword.TryAdd(joined, cleaned);
                    }
                }
            }
            else
            {
                _fallbackSymbolKeywords.Add(cleaned);
            }

            IndexFuzzyKeyword(cleaned);
        }

        foreach (var bucket in _keywordsByFirstToken.Values)
        {
            bucket.Sort((a, b) => string.CompareOrdinal(a.Keyword, b.Keyword));
        }

        _fallbackSymbolKeywords.Sort(StringComparer.Ordinal);

        if (ignoredKeywords is not null)
        {
            var seenIgnored = new HashSet<string>(StringComparer.Ordinal);
            foreach (var raw in ignoredKeywords)
            {
                var cleaned = NormalizeUnicodeAndConfusables(raw).Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(cleaned) && seenIgnored.Add(cleaned))
                {
                    var prefix = IsWordChar(cleaned[0]) ? @"\b" : string.Empty;
                    var suffix = IsWordChar(cleaned[^1]) ? @"\b" : string.Empty;
                    _ignoredKeywordRegexes.Add(new Regex(
                        prefix + Regex.Escape(cleaned) + suffix,
                        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant));
                }
            }
        }

        if (allowedWebPatterns is not null)
        {
            var seenAllowed = new HashSet<string>(StringComparer.Ordinal);
            foreach (var raw in allowedWebPatterns)
            {
                var norm = WebFilterPolicy.NormalizeWebPattern(raw);
                if (!string.IsNullOrEmpty(norm) && seenAllowed.Add(norm))
                {
                    _normalizedAllowedPatterns.Add(norm);
                }
            }
        }
    }

    public string? FindMatch(IEnumerable<string> texts) =>
        FindMatch(texts, browserAddressBarUrl: null, restrictAllowlistToBrowserUrl: false);

    public string? FindMatch(
        IEnumerable<string> texts,
        string? browserAddressBarUrl,
        bool restrictAllowlistToBrowserUrl)
    {
        if (IsEmpty)
        {
            return null;
        }

        var textList = texts as IList<string> ?? texts.ToList();

        // When scanning foreground windows/apps, ONLY a real browser address bar URL may trigger AllowlistExemptsKeywords
        // so typing an allowlisted domain into a focused text field never exempts a blocked page or title.
        var allowlistExempt = _allowlistExemptsKeywords && _normalizedAllowedPatterns.Count > 0 &&
            (restrictAllowlistToBrowserUrl
                ? !string.IsNullOrWhiteSpace(browserAddressBarUrl) && IsTextExemptedByAllowlist(browserAddressBarUrl)
                : textList.Any(IsTextExemptedByAllowlist));
        if (allowlistExempt)
        {
            return null;
        }

        foreach (var raw in textList)
        {
            if (string.IsNullOrEmpty(raw))
            {
                continue;
            }

            var variants = BuildTextVariants(raw);
            foreach (var variant in variants)
            {
                var candidate = ScrubIgnoredKeywords(variant);
                if (string.IsNullOrWhiteSpace(candidate))
                {
                    continue;
                }

                var matched = FindExactMatches(candidate);
                if (matched.Count == 0)
                {
                    FindFuzzyMatches(candidate, matched);
                }

                if (matched.Count > 0)
                {
                    matched.Sort(StringComparer.Ordinal);
                    return matched[0];
                }
            }
        }

        return null;
    }

    public static string? FindMatch(
        IEnumerable<string> texts,
        IEnumerable<string> blockedKeywords,
        IEnumerable<string>? ignoredKeywords = null,
        IEnumerable<string>? allowedWebPatterns = null,
        bool allowlistExemptsKeywords = true)
    {
        var matcher = new CompiledKeywordMatcher(
            blockedKeywords,
            ignoredKeywords,
            allowedWebPatterns,
            allowlistExemptsKeywords);
        return matcher.FindMatch(texts);
    }

    private void IndexFuzzyKeyword(string cleaned)
    {
        var orderedTokens = ExtractOrderedWordTokens(cleaned);

        if (orderedTokens.Count is >= 2 and <= 4)
        {
            var allMin3 = orderedTokens.All(t => t.Length >= 3);
            var maxLen = orderedTokens.Max(t => t.Length);
            var totalChars = orderedTokens.Sum(t => t.Length);

            if (allMin3 && maxLen >= 5 && totalChars >= 9)
            {
                var allowReversed = orderedTokens.Count == 2 && maxLen >= 6 && totalChars >= 10;
                var phrase = new IndexedPhrase(cleaned, [.. orderedTokens], allowReversed);
                foreach (var uniqueToken in orderedTokens.Distinct(StringComparer.Ordinal))
                {
                    if (!_multiWordPhrasesByToken.TryGetValue(uniqueToken, out var list))
                    {
                        list = [];
                        _multiWordPhrasesByToken[uniqueToken] = list;
                    }

                    list.Add(phrase);
                }
            }
        }
        else if (orderedTokens.Count == 1 &&
                 orderedTokens[0] == cleaned &&
                 cleaned.Length >= 7 &&
                 TranspositionSignature(cleaned) is { } sig)
        {
            if (!_longSingleWordsByTranspositionSig.TryGetValue(sig, out var list))
            {
                list = [];
                _longSingleWordsByTranspositionSig[sig] = list;
            }

            list.Add(cleaned);
        }
    }

    private List<string> FindExactMatches(string candidate)
    {
        var matched = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        if (_keywordsByFirstToken.Count > 0)
        {
            var tokens = ExtractWordTokens(candidate);
            foreach (var token in tokens)
            {
                if (_joinedPhraseToKeyword.TryGetValue(token, out var joinedKw) && seen.Add(joinedKw))
                {
                    matched.Add(joinedKw);
                }

                if (!_keywordsByFirstToken.TryGetValue(token, out var bucket))
                {
                    continue;
                }

                foreach (var entry in bucket)
                {
                    if (seen.Contains(entry.Keyword))
                    {
                        continue;
                    }

                    var allExtraPresent = true;
                    foreach (var extra in entry.ExtraTokens)
                    {
                        if (!tokens.Contains(extra))
                        {
                            allExtraPresent = false;
                            break;
                        }
                    }

                    if (!allExtraPresent)
                    {
                        continue;
                    }

                    if (MatchesWordBoundary(entry.Keyword, candidate))
                    {
                        seen.Add(entry.Keyword);
                        matched.Add(entry.Keyword);
                    }
                }
            }
        }

        foreach (var sym in _fallbackSymbolKeywords)
        {
            if (!seen.Contains(sym) && MatchesWordBoundary(sym, candidate))
            {
                seen.Add(sym);
                matched.Add(sym);
            }
        }

        return matched;
    }

    private void FindFuzzyMatches(string candidate, List<string> matched)
    {
        var orderedCandidateTokens = ExtractOrderedWordTokens(candidate);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        if (orderedCandidateTokens.Count >= 2 && _multiWordPhrasesByToken.Count > 0)
        {
            var candidatePhrases = new HashSet<IndexedPhrase>();
            foreach (var tok in orderedCandidateTokens)
            {
                if (_multiWordPhrasesByToken.TryGetValue(tok, out var phrases))
                {
                    foreach (var p in phrases)
                    {
                        candidatePhrases.Add(p);
                    }
                }
            }

            foreach (var phrase in candidatePhrases)
            {
                if (seen.Contains(phrase.Keyword))
                {
                    continue;
                }

                var hit = MatchesOrderedPhrase(phrase.OrderedTokens, orderedCandidateTokens, maxGap: 2, maxFuzzyTokens: 1);
                if (!hit && phrase.AllowReversed)
                {
                    var reversed = new[] { phrase.OrderedTokens[1], phrase.OrderedTokens[0] };
                    hit = MatchesOrderedPhrase(reversed, orderedCandidateTokens, maxGap: 1, maxFuzzyTokens: 1);
                }

                if (hit)
                {
                    seen.Add(phrase.Keyword);
                    matched.Add(phrase.Keyword);
                }
            }
        }

        if (_longSingleWordsByTranspositionSig.Count > 0)
        {
            foreach (var tok in orderedCandidateTokens)
            {
                if (tok.Length < 7)
                {
                    continue;
                }

                var sig = TranspositionSignature(tok);
                if (sig is null || !_longSingleWordsByTranspositionSig.TryGetValue(sig, out var candidates))
                {
                    continue;
                }

                foreach (var kw in candidates)
                {
                    if (!seen.Contains(kw) && IsSingleAdjacentTransposition(tok, kw))
                    {
                        seen.Add(kw);
                        matched.Add(kw);
                    }
                }
            }
        }
    }

    private static bool MatchesOrderedPhrase(
        string[] phraseTokens,
        List<string> candidateTokens,
        int maxGap,
        int maxFuzzyTokens)
    {
        bool Dfs(int phraseIdx, int minCandIdx, int maxCandIdx, int fuzzyUsed, int exactCount)
        {
            if (phraseIdx == phraseTokens.Length)
            {
                return exactCount >= 1;
            }

            var target = phraseTokens[phraseIdx];
            var limit = Math.Min(maxCandIdx, candidateTokens.Count - 1);

            for (var pos = minCandIdx; pos <= limit; pos++)
            {
                var cand = candidateTokens[pos];
                var nextMin = pos + 1;
                var nextMax = pos + 1 + maxGap;

                if (string.Equals(cand, target, StringComparison.Ordinal))
                {
                    if (Dfs(phraseIdx + 1, nextMin, nextMax, fuzzyUsed, exactCount + 1))
                    {
                        return true;
                    }
                }
                else if (fuzzyUsed < maxFuzzyTokens &&
                         target.Length >= 6 &&
                         cand.Length == target.Length &&
                         IsSingleAdjacentTransposition(cand, target))
                {
                    if (Dfs(phraseIdx + 1, nextMin, nextMax, fuzzyUsed + 1, exactCount))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        return Dfs(0, 0, candidateTokens.Count - 1, 0, 0);
    }

    internal static bool IsOptimalStringAlignmentDistanceAtMostOne(string a, string b)
    {
        if (string.Equals(a, b, StringComparison.Ordinal))
        {
            return true;
        }

        var lenDiff = Math.Abs(a.Length - b.Length);
        if (lenDiff > 1)
        {
            return false;
        }

        if (a.Length == b.Length)
        {
            var firstDiff = -1;
            for (var i = 0; i < a.Length; i++)
            {
                if (a[i] != b[i])
                {
                    firstDiff = i;
                    break;
                }
            }

            if (firstDiff < 0)
            {
                return true;
            }

            // Single substitution: everything after firstDiff must match
            var subMatch = true;
            for (var i = firstDiff + 1; i < a.Length; i++)
            {
                if (a[i] != b[i])
                {
                    subMatch = false;
                    break;
                }
            }

            if (subMatch)
            {
                return true;
            }

            // Single adjacent transposition
            if (firstDiff + 1 < a.Length &&
                a[firstDiff] == b[firstDiff + 1] &&
                a[firstDiff + 1] == b[firstDiff])
            {
                for (var i = firstDiff + 2; i < a.Length; i++)
                {
                    if (a[i] != b[i])
                    {
                        return false;
                    }
                }

                return true;
            }

            return false;
        }

        // Single insertion/deletion
        var shorter = a.Length < b.Length ? a : b;
        var longer = a.Length < b.Length ? b : a;
        var si = 0;
        var li = 0;
        var skipped = false;
        while (si < shorter.Length && li < longer.Length)
        {
            if (shorter[si] == longer[li])
            {
                si++;
                li++;
            }
            else if (!skipped)
            {
                skipped = true;
                li++;
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static string? TranspositionSignature(string word)
    {
        if (word.Length < 2)
        {
            return null;
        }

        foreach (var c in word)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
            {
                return null;
            }
        }

        var sorted = word.ToCharArray();
        Array.Sort(sorted);
        return new string(sorted);
    }

    private static bool IsSingleAdjacentTransposition(string a, string b)
    {
        if (a.Length != b.Length || a.Length < 2 || string.Equals(a, b, StringComparison.Ordinal))
        {
            return false;
        }

        for (var i = 0; i < a.Length - 1; i++)
        {
            if (a[i] != b[i])
            {
                if (a[i] != b[i + 1] || a[i + 1] != b[i])
                {
                    return false;
                }

                for (var j = i + 2; j < a.Length; j++)
                {
                    if (a[j] != b[j])
                    {
                        return false;
                    }
                }

                return true;
            }
        }

        return false;
    }

    private static List<string> BuildTextVariants(string raw)
    {
        var cleaned = NormalizeUnicodeAndConfusables(StripInvisibleCharacters(raw));
        var variants = new List<string>(3) { cleaned };
        var isUrlOrQuery =
            cleaned.Contains("://", StringComparison.Ordinal) ||
            cleaned.Contains('?') ||
            (cleaned.Contains('=') && cleaned.Contains('&'));
        var current = cleaned;
        for (var pass = 0; pass < 3 && (current.Contains('%') || (isUrlOrQuery && current.Contains('+'))); pass++)
        {
            var plusDecoded = isUrlOrQuery ? current.Replace('+', ' ') : current;
            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(plusDecoded);
            }
            catch (UriFormatException)
            {
                decoded = plusDecoded;
            }

            decoded = NormalizeUnicodeAndConfusables(StripInvisibleCharacters(decoded));
            if (string.IsNullOrEmpty(decoded) || string.Equals(decoded, current, StringComparison.Ordinal))
            {
                break;
            }

            variants.Add(decoded);
            current = decoded;
        }

        return variants;
    }

    private static string NormalizeUnicodeAndConfusables(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var nfkc = input.Normalize(NormalizationForm.FormKC);
        var decomposed = nfkc.Normalize(NormalizationForm.FormD);
        var sb = new StringBuilder(decomposed.Length);
        var lastWasSpace = false;
        foreach (var ch in decomposed)
        {
            var cat = CharUnicodeInfo.GetUnicodeCategory(ch);
            if (cat is UnicodeCategory.NonSpacingMark or UnicodeCategory.Format)
            {
                continue;
            }

            if (ch == '\uFFFC' || char.IsWhiteSpace(ch))
            {
                if (!lastWasSpace && sb.Length > 0)
                {
                    sb.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            sb.Append(MapConfusable(ch));
            lastWasSpace = false;
        }

        return FoldLeetspeak(sb.ToString().TrimEnd().Normalize(NormalizationForm.FormC));
    }

    /// <summary>
    /// Conservative leetspeak folding (parity with macOS KeywordMatcher.swift):
    /// folds 0->o, 1->i, 3->e, 4->a, 5->s, 7->t, $->s ONLY inside tokens containing at least one ASCII letter,
    /// leaving pure numbers, `@handles`, and `%XX` percent-escapes untouched.
    /// </summary>
    internal static string FoldLeetspeak(string input)
    {
        if (string.IsNullOrEmpty(input)) return input;
        var hasDigitOrSymbol = false;
        foreach (var ch in input)
        {
            if (ch is '0' or '1' or '3' or '4' or '5' or '7' or '$')
            {
                hasDigitOrSymbol = true;
                break;
            }
        }
        if (!hasDigitOrSymbol) return input;

        var chars = input.ToCharArray();
        var i = 0;
        while (i < chars.Length)
        {
            if (!char.IsLetterOrDigit(chars[i]) && chars[i] != '$')
            {
                i++;
                continue;
            }
            var start = i;
            var precededByEscapeOrHandle = start > 0 && chars[start - 1] is '@' or '%';
            var hasLetter = false;
            var hasLeet = false;
            while (i < chars.Length && (char.IsLetterOrDigit(chars[i]) || chars[i] == '$'))
            {
                var c = chars[i];
                if (c is >= 'a' and <= 'z' or >= 'A' and <= 'Z') hasLetter = true;
                if (c is '0' or '1' or '3' or '4' or '5' or '7' or '$') hasLeet = true;
                i++;
            }
            if (!precededByEscapeOrHandle && hasLetter && hasLeet)
            {
                for (var j = start; j < i; j++)
                {
                    chars[j] = chars[j] switch
                    {
                        '0' => 'o',
                        '1' => 'i',
                        '3' => 'e',
                        '4' => 'a',
                        '5' => 's',
                        '7' => 't',
                        '$' => 's',
                        _ => chars[j]
                    };
                }
            }
        }
        return new string(chars);
    }

    private static char MapConfusable(char ch) => ch switch
    {
        '\u0430' or '\u0410' or '\u03B1' or '\u0391' => 'a', // Cyrillic/Greek a/A
        '\u0435' or '\u0415' or '\u03B5' or '\u0395' => 'e', // Cyrillic/Greek e/E
        '\u043E' or '\u041E' or '\u03BF' or '\u039F' => 'o', // Cyrillic/Greek o/O
        '\u0440' or '\u0420' or '\u03C1' or '\u03A1' => 'p', // Cyrillic/Greek p/P
        '\u0441' or '\u0421' => 'c', // Cyrillic c/C
        '\u0443' or '\u0423' => 'y', // Cyrillic y/Y
        '\u0445' or '\u0425' or '\u03C7' or '\u03A7' => 'x', // Cyrillic/Greek x/X
        '\u0456' or '\u0406' or '\u03B9' or '\u0399' => 'i', // Cyrillic/Greek i/I
        '\u043A' or '\u041A' or '\u03BA' or '\u039A' => 'k', // Cyrillic/Greek k/K
        '\u043C' or '\u041C' or '\u039C' => 'm', // Cyrillic/Greek M
        '\u0422' or '\u03A4' => 't', // Cyrillic/Greek T
        '\u0412' or '\u0392' => 'b', // Cyrillic/Greek B
        '\u041D' or '\u0397' => 'h', // Cyrillic/Greek H
        _ => ch
    };

    private static string StripInvisibleCharacters(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var hasInvisible = false;
        foreach (var ch in input)
        {
            if (IsInvisibleFormattingChar(ch))
            {
                hasInvisible = true;
                break;
            }
        }

        if (!hasInvisible)
        {
            return input;
        }

        var buffer = new char[input.Length];
        var len = 0;
        foreach (var ch in input)
        {
            if (!IsInvisibleFormattingChar(ch))
            {
                buffer[len++] = ch;
            }
        }

        return new string(buffer, 0, len);
    }

    private static bool IsInvisibleFormattingChar(char ch) =>
        CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.Format ||
        ch is '\u00AD' or '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\u2060' or '\uFEFF';

    private bool IsTextExemptedByAllowlist(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.Any(char.IsWhiteSpace))
        {
            return false;
        }

        var withScheme = trimmed.Contains("://", StringComparison.Ordinal)
            ? trimmed
            : $"https://{trimmed}";
        if (!Uri.TryCreate(withScheme, UriKind.Absolute, out var uri) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            !uri.Host.Contains('.'))
        {
            return false;
        }

        var normalizedUrl = WebFilterPolicy.NormalizeWebPattern(trimmed);
        var host = WebFilterPolicy.ExtractHost(normalizedUrl) ?? uri.Host.ToLowerInvariant();
        return _normalizedAllowedPatterns.Any(pattern =>
            RuleEvaluator.MatchesUrlOrHostPattern(normalizedUrl, host, pattern));
    }

    private string ScrubIgnoredKeywords(string text)
    {
        if (_ignoredKeywordRegexes.Count == 0)
        {
            return text;
        }

        var result = text;
        foreach (var regex in _ignoredKeywordRegexes)
        {
            result = regex.Replace(result, " ");
        }

        return result;
    }

    internal static bool MatchesWordBoundary(string keyword, string text)
    {
        if (string.IsNullOrEmpty(keyword) || string.IsNullOrEmpty(text))
        {
            return false;
        }

        var prefixBoundary = IsWordChar(keyword[0]);
        var suffixBoundary = IsWordChar(keyword[^1]);

        var searchStart = 0;
        while (searchStart <= text.Length - keyword.Length)
        {
            var idx = text.IndexOf(keyword, searchStart, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            var end = idx + keyword.Length;

            var beforeOk = !prefixBoundary ||
                           idx == 0 ||
                           !IsWordChar(text[idx - 1]) ||
                           (char.IsLower(text[idx - 1]) && char.IsUpper(text[idx]));

            var afterOk = !suffixBoundary ||
                          end == text.Length ||
                          !IsWordChar(text[end]) ||
                          (char.IsLower(text[end - 1]) && char.IsUpper(text[end]));

            if (beforeOk && afterOk)
            {
                return true;
            }

            searchStart = idx + 1;
        }

        return false;
    }

    internal static HashSet<string> ExtractWordTokens(string text)
    {
        var tokens = new HashSet<string>(StringComparer.Ordinal);
        var segments = new List<string>();
        var current = new StringBuilder();
        char? prev = null;

        void FlushRun()
        {
            if (current.Length > 0)
            {
                segments.Add(current.ToString().ToLowerInvariant());
                current.Clear();
            }

            if (segments.Count == 1)
            {
                tokens.Add(segments[0]);
            }
            else if (segments.Count > 1)
            {
                tokens.Add(string.Concat(segments));
                var maxStart = Math.Min(segments.Count, 16);
                for (var i = 0; i < maxStart; i++)
                {
                    var maxEnd = Math.Min(segments.Count, i + 6);
                    var sb = new StringBuilder();
                    for (var j = i; j < maxEnd; j++)
                    {
                        sb.Append(segments[j]);
                        tokens.Add(sb.ToString());
                    }
                }
            }

            segments.Clear();
            prev = null;
        }

        foreach (var ch in text)
        {
            if (IsWordChar(ch))
            {
                if (prev is { } p && char.IsLower(p) && char.IsUpper(ch) && current.Length > 0)
                {
                    segments.Add(current.ToString().ToLowerInvariant());
                    current.Clear();
                }

                current.Append(ch);
                prev = ch;
            }
            else
            {
                FlushRun();
            }
        }

        FlushRun();
        return tokens;
    }

    internal static List<string> ExtractOrderedWordTokens(string text)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        char? prev = null;

        foreach (var ch in text)
        {
            if (IsWordChar(ch))
            {
                if (prev is { } p && char.IsLower(p) && char.IsUpper(ch) && current.Length > 0)
                {
                    result.Add(current.ToString());
                    current.Clear();
                }

                current.Append(char.ToLowerInvariant(ch));
                prev = ch;
            }
            else if (current.Length > 0)
            {
                result.Add(current.ToString());
                current.Clear();
                prev = null;
            }
        }

        if (current.Length > 0)
        {
            result.Add(current.ToString());
        }

        return result;
    }

    private static string? FirstWordToken(string text)
    {
        var sb = new StringBuilder();
        foreach (var ch in text)
        {
            if (IsWordChar(ch))
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
            else if (sb.Length > 0)
            {
                break;
            }
        }

        return sb.Length > 0 ? sb.ToString() : null;
    }

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c);
}
