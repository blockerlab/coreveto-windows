using CoreGuard.Core;
using CoreGuard.Core.Models;
using Xunit;

namespace CoreGuard.Core.Tests;

public sealed class RemoteBlocklistFeedsTests
{
    [Fact]
    public void Catalog_ContainsAllFourteenSharedCoreDpcFeeds()
    {
        Assert.Equal(14, RemoteBlocklistCatalog.AllFeeds.Count);
        Assert.All(RemoteBlocklistCatalog.AllFeeds, feed =>
        {
            var uri = feed.ResolveUri();
            Assert.StartsWith(CoreGuardConstants.DefaultRemoteListsBaseUrl, uri.ToString(), StringComparison.Ordinal);
            Assert.EndsWith(".txt", uri.ToString(), StringComparison.Ordinal);
        });
    }

    [Fact]
    public void BrowserMapper_TranslatesAndroidPackageIds_ToWindowsExecutableTokens()
    {
        var torTokens = RemoteBlocklistCatalog.MapBrowserIdentifierToWindowsTokens("org.torproject.torbrowser");
        Assert.Contains("tor.exe", torTokens);

        var ddgTokens = RemoteBlocklistCatalog.MapBrowserIdentifierToWindowsTokens("com.duckduckgo.mobile.android");
        Assert.Contains("duckduckgo.exe", ddgTokens);

        Assert.Empty(RemoteBlocklistCatalog.MapBrowserIdentifierToWindowsTokens("# comment line"));
    }
}
