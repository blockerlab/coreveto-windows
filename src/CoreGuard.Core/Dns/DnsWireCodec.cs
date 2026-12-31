using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CoreGuard.Core.Dns;

public enum DnsRecordType : ushort
{
    A = 1,
    CNAME = 5,
    PTR = 12,
    TXT = 16,
    AAAA = 28,
    OPT = 41,
    SVCB = 64,
    HTTPS = 65,
    ANY = 255
}

public enum DnsResponseCode : byte
{
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NxDomain = 3,
    NotImplemented = 4,
    Refused = 5
}

public sealed record DnsQuestion(
    string Name,
    DnsRecordType Type,
    ushort Class,
    int QuestionEndOffset);

public sealed record DnsQueryPacket(
    ushort TransactionId,
    ushort Flags,
    DnsQuestion Question,
    byte[] RawBytes);

/// <summary>
/// Clean-room Apache 2.0 RFC 1035 DNS wire parser and response synthesizer.
/// Handles QNAME parsing (with compression pointers), sinkhole responses (0.0.0.0 / :: / NXDOMAIN),
/// and SafeSearch A/AAAA/CNAME synthesis with zero third-party license conflicts.
/// </summary>
public static class DnsWireCodec
{
    public const ushort ClassInternet = 1;

    public static bool TryParseQuery(byte[] packet, out DnsQueryPacket? query)
    {
        query = null;
        if (packet.Length < 12)
        {
            return false;
        }

        var txId = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(0, 2));
        var flags = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(2, 2));
        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));

        // QR bit (0x8000) must be 0 for a standard query, and exactly 1 question is required.
        if ((flags & 0x8000) != 0 || qdCount != 1)
        {
            return false;
        }

        if (!TryReadDomainName(packet, 12, out var qname, out var nextOffset))
        {
            return false;
        }

        if (nextOffset + 4 > packet.Length)
        {
            return false;
        }

        var qtype = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(nextOffset, 2));
        var qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(nextOffset + 2, 2));
        var questionEnd = nextOffset + 4;

        query = new DnsQueryPacket(
            txId,
            flags,
            new DnsQuestion(qname, qtype, qclass, questionEnd),
            packet);
        return true;
    }

    public static byte[] BuildQueryPacket(string domainName, DnsRecordType qtype, ushort transactionId = 0)
    {
        var encodedName = EncodeDomainName(domainName);
        var buf = new byte[12 + encodedName.Length + 4];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), 0x0100); // RD=1 standard query
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(4, 2), 1);      // QDCOUNT=1
        Buffer.BlockCopy(encodedName, 0, buf, 12, encodedName.Length);

        var tail = 12 + encodedName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(tail, 2), (ushort)qtype);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(tail + 2, 2), ClassInternet);
        return buf;
    }

    /// <summary>
    /// Builds a sinkhole response: 0.0.0.0 for A, :: for AAAA, NODATA (NoError/0 answers) for HTTPS/SVCB,
    /// or NXDOMAIN when <paramref name="useNxDomain"/> is true.
    /// </summary>
    public static byte[] BuildBlockedResponse(DnsQueryPacket query, bool useNxDomain = false, uint ttlSeconds = 60)
    {
        if (useNxDomain)
        {
            return BuildEmptyResponse(query, DnsResponseCode.NxDomain);
        }

        return query.Question.Type switch
        {
            DnsRecordType.A => BuildAddressResponse(query, [IPAddress.Any], ttlSeconds),
            DnsRecordType.AAAA => BuildAddressResponse(query, [IPAddress.IPv6Any], ttlSeconds),
            _ => BuildEmptyResponse(query, DnsResponseCode.NoError)
        };
    }

    public static byte[] BuildEmptyResponse(DnsQueryPacket query, DnsResponseCode rcode)
    {
        var qLen = query.Question.QuestionEndOffset - 12;
        var resp = new byte[12 + qLen];

        var rd = (ushort)(query.Flags & 0x0100);
        var respFlags = (ushort)(0x8080 | rd | ((ushort)rcode & 0x000F)); // QR=1, RA=1

        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), query.TransactionId);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1); // QDCOUNT=1
        Buffer.BlockCopy(query.RawBytes, 12, resp, 12, qLen);
        return resp;
    }

    public static byte[] BuildAddressResponse(
        DnsQueryPacket query,
        IReadOnlyList<IPAddress> addresses,
        uint ttlSeconds = 300)
    {
        var expectedFamily = query.Question.Type == DnsRecordType.AAAA
            ? AddressFamily.InterNetworkV6
            : AddressFamily.InterNetwork;

        var matching = addresses.Where(a => a.AddressFamily == expectedFamily).ToList();
        if (matching.Count == 0)
        {
            return BuildEmptyResponse(query, DnsResponseCode.NoError);
        }

        var qLen = query.Question.QuestionEndOffset - 12;
        var rdataLen = expectedFamily == AddressFamily.InterNetworkV6 ? 16 : 4;
        var answerLen = 2 + 2 + 2 + 4 + 2 + rdataLen; // compressed name pointer (0xC00C) + type + class + ttl + rdlen + addr
        var resp = new byte[12 + qLen + (matching.Count * answerLen)];

        var rd = (ushort)(query.Flags & 0x0100);
        var respFlags = (ushort)(0x8080 | rd); // QR=1, RA=1, NOERROR

        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), query.TransactionId);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), (ushort)matching.Count);
        Buffer.BlockCopy(query.RawBytes, 12, resp, 12, qLen);

        var offset = 12 + qLen;
        var rrType = expectedFamily == AddressFamily.InterNetworkV6 ? (ushort)DnsRecordType.AAAA : (ushort)DnsRecordType.A;
        foreach (var addr in matching)
        {
            var bytes = addr.GetAddressBytes();
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset, 2), 0xC00C);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 2, 2), rrType);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 4, 2), ClassInternet);
            BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(offset + 6, 4), ttlSeconds);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 10, 2), (ushort)bytes.Length);
            Buffer.BlockCopy(bytes, 0, resp, offset + 12, bytes.Length);
            offset += answerLen;
        }

        return resp;
    }

    public static byte[] BuildCnameAndAddressResponse(
        DnsQueryPacket query,
        string cnameTarget,
        IReadOnlyList<IPAddress> resolvedAddresses,
        uint ttlSeconds = 300)
    {
        var qLen = query.Question.QuestionEndOffset - 12;
        var encodedCname = EncodeDomainName(cnameTarget);

        var expectedFamily = query.Question.Type == DnsRecordType.AAAA
            ? AddressFamily.InterNetworkV6
            : query.Question.Type == DnsRecordType.A
                ? AddressFamily.InterNetwork
                : (AddressFamily?)null;

        var matchingAddrs = expectedFamily is { } fam
            ? resolvedAddresses.Where(a => a.AddressFamily == fam).ToList()
            : [];

        var cnameRecordLen = 2 + 2 + 2 + 4 + 2 + encodedCname.Length;
        var addrRecordLen = matchingAddrs.Count > 0
            ? 2 + 2 + 2 + 4 + 2 + (expectedFamily == AddressFamily.InterNetworkV6 ? 16 : 4)
            : 0;

        var totalAnswers = 1 + matchingAddrs.Count;
        var resp = new byte[12 + qLen + cnameRecordLen + (matchingAddrs.Count * addrRecordLen)];

        var rd = (ushort)(query.Flags & 0x0100);
        var respFlags = (ushort)(0x8080 | rd);

        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), query.TransactionId);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), (ushort)totalAnswers);
        Buffer.BlockCopy(query.RawBytes, 12, resp, 12, qLen);

        var offset = 12 + qLen;
        var cnameRdataOffset = offset + 12;

        // CNAME answer pointing from question name (0xC00C) -> cnameTarget
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset, 2), 0xC00C);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 2, 2), (ushort)DnsRecordType.CNAME);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 4, 2), ClassInternet);
        BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(offset + 6, 4), ttlSeconds);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 10, 2), (ushort)encodedCname.Length);
        Buffer.BlockCopy(encodedCname, 0, resp, cnameRdataOffset, encodedCname.Length);
        offset += cnameRecordLen;

        // Follow-up A/AAAA answers pointing to the CNAME target offset
        var cnamePointer = (ushort)(0xC000 | cnameRdataOffset);
        foreach (var addr in matchingAddrs)
        {
            var bytes = addr.GetAddressBytes();
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset, 2), cnamePointer);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 2, 2), (ushort)query.Question.Type);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 4, 2), ClassInternet);
            BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(offset + 6, 4), ttlSeconds);
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(offset + 10, 2), (ushort)bytes.Length);
            Buffer.BlockCopy(bytes, 0, resp, offset + 12, bytes.Length);
            offset += addrRecordLen;
        }

        return resp;
    }

    public static byte[] RewriteTransactionId(byte[] responsePacket, ushort transactionId)
    {
        var copy = new byte[responsePacket.Length];
        Buffer.BlockCopy(responsePacket, 0, copy, 0, responsePacket.Length);
        if (copy.Length >= 2)
        {
            BinaryPrimitives.WriteUInt16BigEndian(copy.AsSpan(0, 2), transactionId);
        }

        return copy;
    }

    public static uint ExtractMinAnswerTtlSeconds(
        byte[] responsePacket,
        uint minClamp = 15,
        uint maxClamp = 1800,
        uint noAnswerDefault = 30,
        uint fallbackDefault = 60)
    {
        if (responsePacket.Length < 12)
        {
            return fallbackDefault;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(6, 2));
        if (anCount == 0)
        {
            return noAnswerDefault;
        }

        var offset = 12;
        for (var q = 0; q < qdCount; q++)
        {
            offset = SkipDomainName(responsePacket, offset);
            if (offset < 0 || offset + 4 > responsePacket.Length)
            {
                return fallbackDefault;
            }

            offset += 4;
        }

        var minTtl = uint.MaxValue;
        for (var a = 0; a < anCount; a++)
        {
            offset = SkipDomainName(responsePacket, offset);
            if (offset < 0 || offset + 10 > responsePacket.Length)
            {
                break;
            }

            var rtype = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(offset, 2));
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(responsePacket.AsSpan(offset + 4, 4));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(offset + 8, 2));
            if (rtype != (ushort)DnsRecordType.OPT && ttl < minTtl)
            {
                minTtl = ttl;
            }

            offset += 10 + rdLen;
            if (offset > responsePacket.Length)
            {
                break;
            }
        }

        if (minTtl == uint.MaxValue)
        {
            return fallbackDefault;
        }

        return Math.Clamp(minTtl, minClamp, maxClamp);
    }

    /// <summary>
    /// Rewrites DNS header transaction ID and resource-record TTLs while leaving EDNS0 OPT (type 41)
    /// pseudo-records untouched because their 32-bit TTL slot carries extended RCODE, version, and flags.
    /// </summary>
    public static byte[] RewriteTransactionIdAndTtls(
        byte[] responsePacket,
        ushort transactionId,
        uint? ttlDecrementSeconds = null,
        uint? fixedTtlSeconds = null)
    {
        var copy = new byte[responsePacket.Length];
        Buffer.BlockCopy(responsePacket, 0, copy, 0, responsePacket.Length);
        if (copy.Length < 12)
        {
            if (copy.Length >= 2)
            {
                BinaryPrimitives.WriteUInt16BigEndian(copy.AsSpan(0, 2), transactionId);
            }

            return copy;
        }

        BinaryPrimitives.WriteUInt16BigEndian(copy.AsSpan(0, 2), transactionId);
        if (!ttlDecrementSeconds.HasValue && !fixedTtlSeconds.HasValue)
        {
            return copy;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(6, 2));
        var nsCount = BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(8, 2));
        var arCount = BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(10, 2));

        var offset = 12;
        for (var q = 0; q < qdCount; q++)
        {
            offset = SkipDomainName(copy, offset);
            if (offset < 0 || offset + 4 > copy.Length)
            {
                return copy;
            }

            offset += 4;
        }

        var totalRrs = anCount + nsCount + arCount;
        for (var i = 0; i < totalRrs; i++)
        {
            offset = SkipDomainName(copy, offset);
            if (offset < 0 || offset + 10 > copy.Length)
            {
                return copy;
            }

            var rtype = BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(offset, 2));
            var existingTtl = BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(offset + 4, 4));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(offset + 8, 2));
            if (offset + 10 + rdLen > copy.Length)
            {
                return copy;
            }

            // Never modify EDNS0 OPT (type 41) pseudo-RR TTL field.
            if (rtype != (ushort)DnsRecordType.OPT)
            {
                uint newTtl;
                if (fixedTtlSeconds.HasValue)
                {
                    var clamped = Math.Max(1u, fixedTtlSeconds.Value);
                    newTtl = existingTtl == 0 ? clamped : Math.Min(existingTtl, clamped);
                }
                else
                {
                    var dec = ttlDecrementSeconds!.Value;
                    newTtl = existingTtl > dec ? Math.Max(1u, existingTtl - dec) : 1u;
                }

                BinaryPrimitives.WriteUInt32BigEndian(copy.AsSpan(offset + 4, 4), newTtl);
            }

            offset += 10 + rdLen;
        }

        return copy;
    }

    private static int SkipDomainName(byte[] packet, int offset)
    {
        var guard = 0;
        while (offset < packet.Length && guard++ < 128)
        {
            var len = packet[offset];
            if (len == 0)
            {
                return offset + 1;
            }

            if ((len & 0xC0) == 0xC0)
            {
                return offset + 2 <= packet.Length ? offset + 2 : -1;
            }

            if ((len & 0xC0) != 0)
            {
                return -1;
            }

            offset += 1 + len;
        }

        return -1;
    }

    public static int GetEdnsMaxUdpPayload(byte[] queryPacket)
    {
        const int DefaultUdpPayload = 512;
        if (queryPacket.Length < 12)
        {
            return DefaultUdpPayload;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(6, 2));
        var nsCount = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(8, 2));
        var arCount = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(10, 2));
        if (arCount == 0)
        {
            return DefaultUdpPayload;
        }

        var offset = 12;
        for (var q = 0; q < qdCount; q++)
        {
            if (!TryReadDomainName(queryPacket, offset, out _, out offset) || offset + 4 > queryPacket.Length)
            {
                return DefaultUdpPayload;
            }

            offset += 4;
        }

        for (var i = 0; i < anCount + nsCount; i++)
        {
            if (!TryReadDomainName(queryPacket, offset, out _, out offset) || offset + 10 > queryPacket.Length)
            {
                return DefaultUdpPayload;
            }

            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(offset + 8, 2));
            offset += 10 + rdLen;
            if (offset > queryPacket.Length)
            {
                return DefaultUdpPayload;
            }
        }

        for (var a = 0; a < arCount; a++)
        {
            if (!TryReadDomainName(queryPacket, offset, out _, out offset) || offset + 10 > queryPacket.Length)
            {
                return DefaultUdpPayload;
            }

            var rtype = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(offset, 2));
            var rclass = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(offset + 2, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.AsSpan(offset + 8, 2));
            if (rtype == 41) // EDNS0 OPT pseudo-RR
            {
                return Math.Max(DefaultUdpPayload, (int)rclass);
            }

            offset += 10 + rdLen;
            if (offset > queryPacket.Length)
            {
                return DefaultUdpPayload;
            }
        }

        return DefaultUdpPayload;
    }

    public static byte[] BuildTruncatedResponse(DnsQueryPacket query, byte[] responsePacket)
    {
        var qLen = Math.Max(0, query.Question.QuestionEndOffset - 12);
        var truncated = new byte[12 + qLen];
        if (responsePacket.Length >= 12)
        {
            Buffer.BlockCopy(responsePacket, 0, truncated, 0, 12);
        }

        BinaryPrimitives.WriteUInt16BigEndian(truncated.AsSpan(0, 2), query.TransactionId);
        truncated[2] |= 0x82; // QR=1, TC=1
        BinaryPrimitives.WriteUInt16BigEndian(truncated.AsSpan(4, 2), 1); // QDCOUNT=1
        Array.Clear(truncated, 6, 6); // Zero ANCOUNT, NSCOUNT, ARCOUNT
        if (qLen > 0)
        {
            Buffer.BlockCopy(query.RawBytes, 12, truncated, 12, qLen);
        }

        return truncated;
    }

    public static IReadOnlyList<IPAddress> ExtractResponseAddresses(byte[] responsePacket)
    {
        var results = new List<IPAddress>();
        if (responsePacket.Length < 12)
        {
            return results;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(6, 2));
        var offset = 12;

        for (var q = 0; q < qdCount; q++)
        {
            if (!TryReadDomainName(responsePacket, offset, out _, out offset) || offset + 4 > responsePacket.Length)
            {
                return results;
            }

            offset += 4;
        }

        for (var a = 0; a < anCount; a++)
        {
            if (!TryReadDomainName(responsePacket, offset, out _, out offset) || offset + 10 > responsePacket.Length)
            {
                break;
            }

            var rtype = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(offset, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > responsePacket.Length)
            {
                break;
            }

            if (rtype == DnsRecordType.A && rdLen == 4)
            {
                results.Add(new IPAddress(responsePacket.AsSpan(offset, 4)));
            }
            else if (rtype == DnsRecordType.AAAA && rdLen == 16)
            {
                results.Add(new IPAddress(responsePacket.AsSpan(offset, 16)));
            }

            offset += rdLen;
        }

        return results;
    }

    public static IReadOnlyList<string> ExtractCnameTargets(byte[] responsePacket)
    {
        var results = new List<string>();
        if (responsePacket.Length < 12)
        {
            return results;
        }

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(6, 2));
        var offset = 12;

        for (var q = 0; q < qdCount; q++)
        {
            if (!TryReadDomainName(responsePacket, offset, out _, out offset) || offset + 4 > responsePacket.Length)
            {
                return results;
            }

            offset += 4;
        }

        for (var a = 0; a < anCount; a++)
        {
            if (!TryReadDomainName(responsePacket, offset, out _, out offset) || offset + 10 > responsePacket.Length)
            {
                break;
            }

            var rtype = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(offset, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(responsePacket.AsSpan(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > responsePacket.Length)
            {
                break;
            }

            if (rtype == DnsRecordType.CNAME &&
                TryReadDomainName(responsePacket, offset, out var target, out _) &&
                !string.IsNullOrWhiteSpace(target))
            {
                results.Add(target);
            }

            offset += rdLen;
        }

        return results;
    }

    public static byte[] EncodeDomainName(string domainName)
    {
        var trimmed = domainName.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(trimmed))
        {
            return [0];
        }

        var labels = trimmed.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var totalLen = labels.Sum(l => 1 + Encoding.ASCII.GetByteCount(l)) + 1;
        var buf = new byte[totalLen];
        var pos = 0;

        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63)
            {
                throw new ArgumentException($"DNS label exceeds 63 bytes: {label}", nameof(domainName));
            }

            buf[pos++] = (byte)bytes.Length;
            Buffer.BlockCopy(bytes, 0, buf, pos, bytes.Length);
            pos += bytes.Length;
        }

        buf[pos] = 0;
        return buf;
    }

    public static bool TryReadDomainName(byte[] packet, int startOffset, out string name, out int nextOffset)
    {
        name = string.Empty;
        nextOffset = startOffset;

        var labels = new List<string>();
        var pos = startOffset;
        var jumped = false;
        var jumpCount = 0;
        var wireBytes = 1; // count terminating zero byte
        var maxAllowedPointer = packet.Length;

        while (pos < packet.Length)
        {
            var len = packet[pos];
            if (len == 0)
            {
                if (!jumped)
                {
                    nextOffset = pos + 1;
                }

                name = string.Join('.', labels).ToLowerInvariant();
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= packet.Length || ++jumpCount > 16)
                {
                    return false;
                }

                var pointer = ((len & 0x3F) << 8) | packet[pos + 1];
                if (pointer < 12 || pointer >= pos || pointer >= maxAllowedPointer)
                {
                    return false;
                }

                if (!jumped)
                {
                    nextOffset = pos + 2;
                    jumped = true;
                }

                maxAllowedPointer = pos;
                pos = pointer;
                continue;
            }

            if ((len & 0xC0) != 0 || pos + 1 + len > packet.Length)
            {
                return false;
            }

            wireBytes += 1 + len;
            if (wireBytes > 255)
            {
                return false;
            }

            labels.Add(Encoding.ASCII.GetString(packet, pos + 1, len));
            pos += 1 + len;
        }

        return false;
    }
}
