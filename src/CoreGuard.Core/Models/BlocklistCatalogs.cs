namespace CoreGuard.Core.Models;

public enum BlocklistCategoryPack
{
    SocialMedia,
    VideoStreaming,
    GamingAndChat,
    VpnAndProxies,
    UnmoderatedAiTools,
    AdultAndMixed
}

public static class BlocklistCategoryPackCatalog
{
    public static IReadOnlyList<string> GetDomains(BlocklistCategoryPack pack) => pack switch
    {
        BlocklistCategoryPack.SocialMedia =>
        [
            "x.com", "twitter.com", "instagram.com", "tiktok.com", "reddit.com", "old.reddit.com",
            "facebook.com", "threads.net", "bsky.app"
        ],
        BlocklistCategoryPack.VideoStreaming =>
        [
            "youtube.com", "youtu.be", "m.youtube.com", "twitch.tv", "netflix.com", "kick.com",
            "dailymotion.com", "vimeo.com"
        ],
        BlocklistCategoryPack.GamingAndChat =>
        [
            "steampowered.com", "steamcommunity.com", "epicgames.com", "discord.com", "discord.gg",
            "battle.net", "roblox.com"
        ],
        BlocklistCategoryPack.VpnAndProxies =>
        [
            "nordvpn.com", "expressvpn.com", "mullvad.net", "protonvpn.com", "hide.me",
            "croxyproxy.com", "kproxy.com", "hidester.com", "4everproxy.com", "blockaway.net",
            "proxyium.com", "plainproxies.com", "megaproxy.com",
            "picuki.com", "sotwe.com", "twuko.com", "urlebird.com"
        ],
        BlocklistCategoryPack.UnmoderatedAiTools =>
        [
            "agnai.chat", "candy.ai", "cfake.com", "chub.ai", "civitai.com", "dreamgf.ai",
            "fantacy.ai", "harpy.chat", "icegirls.ai", "kupid.ai", "muah.ai", "nastia.ai",
            "risuai.xyz", "seduced.ai", "soulgen.ai", "soulgen.net", "undress.ai", "undress.app",
            "venus.chub.ai"
        ],
        BlocklistCategoryPack.AdultAndMixed =>
        [
            "onlyfans.com", "fansly.com", "chaturbate.com", "stripchat.com",
            "4chan.org", "4channel.org", "rule34.xxx"
        ],
        _ => []
    };

    public static IReadOnlyList<string> GetDefaultAppNames(BlocklistCategoryPack pack) => pack switch
    {
        BlocklistCategoryPack.GamingAndChat =>
        [
            "Steam", "steam.exe", "Epic Games Launcher", "EpicGamesLauncher.exe",
            "Discord", "Discord.exe", "Battle.net", "Battle.net.exe", "Roblox", "RobloxPlayerBeta.exe"
        ],
        _ => []
    };
}

public enum MixedService
{
    Telegram,
    Reddit,
    Discord,
    XTwitter,
    Instagram,
    TikTok,
    Snapchat,
    Tumblr
}

public sealed record MixedServiceBlock(MixedService Service, MixedServiceScope Scope = MixedServiceScope.AppAndWeb)
{
    public bool BlocksApp => Scope is MixedServiceScope.AppAndWeb or MixedServiceScope.AppOnly;
    public bool BlocksWeb => Scope is MixedServiceScope.AppAndWeb or MixedServiceScope.WebOnly;

    public static bool Covers(MixedServiceScope candidate, MixedServiceScope required)
    {
        var candApp = candidate is MixedServiceScope.AppAndWeb or MixedServiceScope.AppOnly;
        var candWeb = candidate is MixedServiceScope.AppAndWeb or MixedServiceScope.WebOnly;
        var reqApp = required is MixedServiceScope.AppAndWeb or MixedServiceScope.AppOnly;
        var reqWeb = required is MixedServiceScope.AppAndWeb or MixedServiceScope.WebOnly;
        return (!reqApp || candApp) && (!reqWeb || candWeb);
    }
}

public static class MixedServiceCatalog
{
    public static IReadOnlyList<string> GetDomains(MixedService service) => service switch
    {
        MixedService.Telegram =>
        [
            "telegram.org", "web.telegram.org", "k.web.telegram.org", "z.web.telegram.org",
            "a.web.telegram.org", "desktop.telegram.org", "t.me", "telegram.me", "telegram.dog",
            "telegra.ph", "telesco.pe", "tdesktop.com", "cdn-telegram.org"
        ],
        MixedService.Reddit =>
        [
            "reddit.com", "old.reddit.com", "new.reddit.com", "i.reddit.com", "m.reddit.com",
            "np.reddit.com", "sh.reddit.com", "amp.reddit.com", "oauth.reddit.com",
            "gateway.reddit.com", "redd.it", "i.redd.it", "v.redd.it", "preview.redd.it",
            "external-preview.redd.it", "redditmedia.com", "redditstatic.com"
        ],
        MixedService.Discord =>
        [
            "discord.com", "canary.discord.com", "ptb.discord.com", "discord.gg",
            "gateway.discord.gg", "discordapp.com", "cdn.discordapp.com", "discordapp.net",
            "media.discordapp.net", "discord.media", "discord.gift", "discord.new"
        ],
        MixedService.XTwitter =>
        [
            "x.com", "mobile.x.com", "api.x.com", "twitter.com", "mobile.twitter.com",
            "api.twitter.com", "t.co", "twimg.com", "pbs.twimg.com", "video.twimg.com", "abs.twimg.com"
        ],
        MixedService.Instagram =>
        [
            "instagram.com", "i.instagram.com", "graph.instagram.com", "cdninstagram.com", "instagr.am"
        ],
        MixedService.TikTok =>
        [
            "tiktok.com", "m.tiktok.com", "vm.tiktok.com", "tiktokcdn.com", "tiktokv.com"
        ],
        MixedService.Snapchat =>
        [
            "snapchat.com", "web.snapchat.com", "accounts.snapchat.com", "sc-cdn.net"
        ],
        MixedService.Tumblr =>
        [
            "tumblr.com", "api.tumblr.com", "assets.tumblr.com"
        ],
        _ => []
    };

    public static IReadOnlyList<string> GetAppTokens(MixedService service) => service switch
    {
        MixedService.Telegram => ["Telegram", "Telegram.exe", "Telegram Desktop", "Unigram.exe", "org.telegram.desktop"],
        MixedService.Reddit => ["Reddit", "Reddit.exe"],
        MixedService.Discord => ["Discord", "Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"],
        MixedService.XTwitter => ["Twitter", "X.exe"],
        MixedService.Instagram => ["Instagram", "Instagram.exe"],
        MixedService.TikTok => ["TikTok", "TikTok.exe"],
        MixedService.Snapchat => ["Snapchat", "Snapchat.exe"],
        MixedService.Tumblr => ["Tumblr", "Tumblr.exe"],
        _ => []
    };
}

/// <summary>
/// Recurring daily schedule window supporting overnight wrap (e.g., 22:00 -> 06:30).
/// Weekday numbering matches CoreGuard macOS / Apple Calendar: 1 = Sunday .. 7 = Saturday.
/// </summary>
public sealed record DailyScheduleWindow
{
    public bool Enabled { get; init; }
    public int StartHour { get; init; } = 22;
    public int StartMinute { get; init; }
    public int EndHour { get; init; } = 6;
    public int EndMinute { get; init; } = 30;
    public HashSet<int> ActiveWeekdays { get; init; } = [1, 2, 3, 4, 5, 6, 7];
    public bool EnforcesInternetBlackout { get; init; }
    public bool EnforcesFocusAppsAndWeb { get; init; } = true;
    public bool EnforcesScreenLock { get; init; }

    public DailyScheduleWindow Normalized()
    {
        var days = ActiveWeekdays.Where(d => d is >= 1 and <= 7).ToHashSet();
        if (days.Count == 0)
        {
            days = [1, 2, 3, 4, 5, 6, 7];
        }

        return this with
        {
            StartHour = Math.Clamp(StartHour, 0, 23),
            StartMinute = Math.Clamp(StartMinute, 0, 59),
            EndHour = Math.Clamp(EndHour, 0, 23),
            EndMinute = Math.Clamp(EndMinute, 0, 59),
            ActiveWeekdays = days
        };
    }

    public bool IsActive(DateTimeOffset localDateTime)
    {
        if (!Enabled)
        {
            return false;
        }

        var local = localDateTime.ToLocalTime();
        var normalized = Normalized();
        var weekday = ToCoreGuardWeekday(local.DayOfWeek);
        var current = (local.Hour * 60) + local.Minute;
        var start = (normalized.StartHour * 60) + normalized.StartMinute;
        var end = (normalized.EndHour * 60) + normalized.EndMinute;

        if (start == end)
        {
            return normalized.ActiveWeekdays.Contains(weekday);
        }

        if (start < end)
        {
            return normalized.ActiveWeekdays.Contains(weekday) && current >= start && current < end;
        }

        // Overnight wrap (e.g. 22:00 -> 06:30)
        if (current >= start)
        {
            return normalized.ActiveWeekdays.Contains(weekday);
        }

        if (current < end)
        {
            var yesterday = weekday == 1 ? 7 : weekday - 1;
            return normalized.ActiveWeekdays.Contains(yesterday);
        }

        return false;
    }

    public static int ToCoreGuardWeekday(DayOfWeek dayOfWeek) => (int)dayOfWeek + 1;

    /// <summary>
    /// Returns true if this schedule is active on every (weekday, minute-of-day) covered by <paramref name="other"/>.
    /// Used to verify strict window expansion without triggering false cooldowns.
    /// </summary>
    public bool CoversAllMinutesOf(DailyScheduleWindow other)
    {
        var mine = Normalized();
        var theirs = other.Normalized();
        if (!theirs.Enabled)
        {
            return true;
        }

        if (!mine.Enabled)
        {
            return false;
        }

        var myStart = (mine.StartHour * 60) + mine.StartMinute;
        var myEnd = (mine.EndHour * 60) + mine.EndMinute;
        var theirStart = (theirs.StartHour * 60) + theirs.StartMinute;
        var theirEnd = (theirs.EndHour * 60) + theirs.EndMinute;

        for (var weekday = 1; weekday <= 7; weekday++)
        {
            var prevDay = weekday == 1 ? 7 : weekday - 1;
            for (var minute = 0; minute < 1440; minute++)
            {
                var theirActive = IsMinuteActive(theirs.ActiveWeekdays, theirStart, theirEnd, weekday, prevDay, minute);
                if (!theirActive)
                {
                    continue;
                }

                if (!IsMinuteActive(mine.ActiveWeekdays, myStart, myEnd, weekday, prevDay, minute))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool IsMinuteActive(HashSet<int> weekdays, int start, int end, int weekday, int yesterday, int minute)
    {
        if (start == end)
        {
            return weekdays.Contains(weekday);
        }

        if (start < end)
        {
            return weekdays.Contains(weekday) && minute >= start && minute < end;
        }

        if (minute >= start)
        {
            return weekdays.Contains(weekday);
        }

        if (minute < end)
        {
            return weekdays.Contains(yesterday);
        }

        return false;
    }

    public bool Equals(DailyScheduleWindow? other)
    {
        if (other is null)
        {
            return false;
        }

        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return Enabled == other.Enabled &&
               StartHour == other.StartHour &&
               StartMinute == other.StartMinute &&
               EndHour == other.EndHour &&
               EndMinute == other.EndMinute &&
               EnforcesInternetBlackout == other.EnforcesInternetBlackout &&
               EnforcesFocusAppsAndWeb == other.EnforcesFocusAppsAndWeb &&
               EnforcesScreenLock == other.EnforcesScreenLock &&
               ActiveWeekdays.SetEquals(other.ActiveWeekdays);
    }

    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.Add(Enabled);
        hc.Add(StartHour);
        hc.Add(StartMinute);
        hc.Add(EndHour);
        hc.Add(EndMinute);
        hc.Add(EnforcesInternetBlackout);
        hc.Add(EnforcesFocusAppsAndWeb);
        hc.Add(EnforcesScreenLock);
        foreach (var d in ActiveWeekdays.Order())
        {
            hc.Add(d);
        }

        return hc.ToHashCode();
    }
}
