/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Norn <https://www.github.com/Vanaheimr/Norn>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTP
{

    public static class NTPPacketExtensions
    {

        /// <summary>
        /// The value of an optional UniqueIdentifier extension.
        /// </summary>
        public static Byte[]?                                  UniqueIdentifier              (this NTPPacket NTPPacket)
            => NTPPacket.Extensions.FirstOrDefault(extension => extension.Type == ExtensionTypes.UniqueIdentifier)?.Value;

        /// <summary>
        /// The value of an optional UniqueIdentifier extension.
        /// </summary>
        public static UniqueIdentifierExtension?               UniqueIdentifierExtension     (this NTPPacket NTPPacket)
            => NTPPacket.Extensions.FirstOrDefault(extension => extension.Type == ExtensionTypes.UniqueIdentifier)              as UniqueIdentifierExtension;

        /// <summary>
        /// The value of an optional NTS Cookie extension.
        /// </summary>
        public static NTSCookieExtension?                      NTSCookieExtension            (this NTPPacket NTPPacket)
            => NTPPacket.Extensions.FirstOrDefault(extension => extension.Type == ExtensionTypes.NTSCookie)                     as NTSCookieExtension;

        /// <summary>
        /// The value of an optional NTS Request Signed Response extension.
        /// </summary>
        public static NTSRequestSignedResponseExtension?       NTSRequestSignedResponse      (this NTPPacket NTPPacket)
            => NTPPacket.Extensions.FirstOrDefault(extension => extension.Type == ExtensionTypes.NTSRequestSignedResponse)      as NTSRequestSignedResponseExtension;

        /// <summary>
        /// The value of an optional NTS Signed Response Announcement extension.
        /// </summary>
        public static NTSSignedResponseAnnouncementExtension?  NTSSignedResponseAnnouncement (this NTPPacket NTPPacket)
            => NTPPacket.Extensions.FirstOrDefault(extension => extension.Type == ExtensionTypes.NTSSignedResponseAnnouncement) as NTSSignedResponseAnnouncementExtension;

        /// <summary>
        /// The value of an optional NTS Signed Response extension.
        /// </summary>
        public static NTSSignedResponseExtension?              NTSSignedResponse             (this NTPPacket NTPPacket)
            => NTPPacket.Extensions.FirstOrDefault(extension => extension.Type == ExtensionTypes.NTSSignedResponse)             as NTSSignedResponseExtension;




        /// <summary>
        /// Calculates the 32-bit NTP Peer Id for IPv6 addresses, e.g. ED11CC5F.
        /// </summary>
        /// <param name="IPv6Address">An IPv6 address.</param>
        public static Span<Byte> GetNTPPeerId(IPv6Address IPv6Address)

            => new (
                   MD5.HashData(
                       IPv6Address.GetBytes()
                   ),
                   0,
                   4
               );


    }


    // Stratum  Meaning
    //   ----------------------------------------------
    //   0        kiss-o'-death message (see below)
    //   1        primary reference (e.g., synchronized by radio clock)
    //   2-15     secondary reference (synchronized by NTP or SNTP)
    //   16-255   reserved


    /// <summary>
    /// The NTP request (RFC 5905).
    /// </summary>
    /// <param name="LI"></param>
    /// <param name="VN"></param>
    /// <param name="Mode"></param>
    /// <param name="Stratum"></param>
    /// <param name="Poll"></param>
    /// <param name="Precision"></param>
    /// <param name="RootDelay"></param>
    /// <param name="RootDispersion"></param>
    /// <param name="ReferenceIdentifier"></param>
    /// <param name="ReferenceTimestamp"></param>
    /// <param name="OriginateTimestamp"></param>
    /// <param name="ReceiveTimestamp"></param>
    /// <param name="TransmitTimestamp"></param>
    /// <param name="Extensions"></param>
    /// 
    /// <param name="Request"></param>
    /// <param name="ResponseBytes"></param>
    public class NTPPacket(Byte?                       LI                          = null,
                           Byte?                       VN                          = null,
                           Byte?                       Mode                        = null,
                           Byte?                       Stratum                     = null,
                           Byte?                       Poll                        = null,
                           SByte?                      Precision                   = null,
                           UInt32?                     RootDelay                   = null,
                           UInt32?                     RootDispersion              = null,
                           ReferenceIdentifier?        ReferenceIdentifier         = null,
                           UInt64?                     ReferenceTimestamp          = null,
                           UInt64?                     OriginateTimestamp          = null,
                           UInt64?                     ReceiveTimestamp            = null,
                           UInt64?                     TransmitTimestamp           = null,
                           IEnumerable<NTPExtension>?  Extensions                  = null,
                           Int32?                      KeyId                       = null,
                           Byte[]?                     MessageDigest               = null,
                           UInt64?                     DestinationTimestamp        = null,

                           NTPPacket?                  Request                     = null,
                           Byte[]?                     ResponseBytes               = null,
                           String?                     ErrorMessage                = null,
                           Int64?                      SendStopwatchTimestamp      = null,
                           Int64?                      ReceiveStopwatchTimestamp   = null,
                           UInt64?                     RequestTransmitTimestamp    = null,
                           DateTime?                   DestinationTime             = null)

    {

        #region Data

        /// <summary>
        /// The NTP prime epoch, 1900-01-01T00:00:00Z — the start of era 0 (RFC 5905 § 6).
        /// </summary>
        public static readonly DateTime  NTPEpoch        = new (1900, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        /// <summary>
        /// The earliest instant an era is resolved against, whatever the clock says: 2026-01-01.
        /// </summary>
        /// <remarks>
        /// RFC 5905 § 6 leaves the era to context, and the context is the clock - but the clock
        /// asking NTP for the time is the clock that may be wrong. Embedded gear without a
        /// battery-backed clock boots at the Unix epoch, and the era nearest 1970 puts every
        /// time after 2038-01-19 into the early 1900s. No correct clock can read earlier than
        /// the day this was written, so a reading before it is taken as it: within
        /// 68 years of it, 1958 to 2094, a timestamp resolves to its own era whatever the clock
        /// said. ntpd pivots on its build date and chrony on configure --with-ntp-era for the
        /// same reason.
        /// </remarks>
        public static readonly DateTime  EraFloor        = new (2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        /// <summary>
        /// Seconds per era, 2^32. The 32-bit second count on the wire wraps this often —
        /// every 136 years, first on 2036-02-07T06:28:16Z.
        /// </summary>
        public const           Int64     SecondsPerEra   = 4294967296L;

        #endregion

        #region Properties

        /// <summary>
        /// Leap Indicator (2 Bit, default: 0)
        /// </summary>
        public Byte                        LI                     { get; } = LI                  ?? 0;

        /// <summary>
        /// Version Number (3 Bit, default: 4)
        /// </summary>
        public Byte                        VN                     { get; } = VN                  ?? 4;

        /// <summary>
        /// Mode (3 Bit, client default: 3)
        /// </summary>
        public Byte                        Mode                   { get; } = Mode                ?? 3;

        /// <summary>
        /// Stratum (client default: 0)
        /// </summary>
        public Byte                        Stratum                { get; } = Stratum             ?? 0;

        /// <summary>
        /// Poll (2^n exponential value, e.g. 4 for 16 seconds)
        /// </summary>
        public Byte                        Poll                   { get; } = Poll                ?? 4;

        /// <summary>
        /// Precision (as two's complement, e.g. -6)
        /// </summary>
        public SByte                       Precision              { get; } = Precision           ?? -6;

        /// <summary>
        /// Root Delay (16.16 fixed point format)
        /// </summary>
        public UInt32                      RootDelay              { get; } = RootDelay           ?? 0;

        /// <summary>
        /// Root Dispersion (16.16 fixed point format)
        /// </summary>
        public UInt32                      RootDispersion         { get; } = RootDispersion      ?? 0;

        /// <summary>
        /// Reference Identifier
        /// </summary>
        public ReferenceIdentifier         ReferenceIdentifier    { get; } = ReferenceIdentifier ?? NTP.ReferenceIdentifier.Zero;

        /// <summary>
        /// Reference Timestamp (64 Bit)
        /// Default for clients: 0
        /// </summary>
        public UInt64                      ReferenceTimestamp     { get; } = ReferenceTimestamp  ?? 0;

        /// <summary>
        /// Originate Timestamp (64 Bit)
        /// Default for clients: 0
        /// </summary>
        public UInt64                      OriginateTimestamp     { get; } = OriginateTimestamp  ?? 0;

        /// <summary>
        /// Receive Timestamp (64 Bit)
        /// Default for clients: 0
        /// </summary>
        public UInt64                      ReceiveTimestamp       { get; } = ReceiveTimestamp    ?? 0;

        /// <summary>
        /// Transmit Timestamp (64 Bit)
        /// Will normally be set to the current time when the request is sent.
        /// </summary>
        public UInt64?                     TransmitTimestamp      { get; } = TransmitTimestamp;

        /// <summary>
        /// The optional enumeration of NTP extensions.
        /// </summary>
        public IEnumerable<NTPExtension>   Extensions             { get; } = Extensions          ?? [];

        /// <summary>
        /// Optional 4 byte key identification
        /// </summary>
        public Int32?                      KeyId                  { get; } = KeyId;

        /// <summary>
        /// Optional 16 byte message digest
        /// </summary>
        public Byte[]?                     MessageDigest          { get; } = MessageDigest;

        /// <summary>
        /// Optional 64 bit destination timestamp
        /// Note: This timestamp is not part of the packet itself!
        /// It is captured upon arrival and returned in the receive buffer along with the buffer length and data.
        /// </summary>
        public UInt64?                     DestinationTimestamp   { get; } = DestinationTimestamp;

        /// <summary>
        /// High-resolution Stopwatch timestamp captured immediately before sending the request.
        /// </summary>
        public Int64?                      SendStopwatchTimestamp { get; } = SendStopwatchTimestamp;

        /// <summary>
        /// High-resolution Stopwatch timestamp captured immediately after receiving the response.
        /// </summary>
        public Int64?                      ReceiveStopwatchTimestamp { get; } = ReceiveStopwatchTimestamp;

        /// <summary>
        /// T1 as the client recorded it when the request went out, rather than as the server
        /// echoed it back.
        /// </summary>
        /// <remarks>
        /// <para>
        /// On UDP it is taken once the request is sent, while the echo was read before the
        /// request was built: the reading right before the send plus the send, up to the
        /// median of the recent sends, so that neither the cost of the first datagram of a fresh socket
        /// nor a stall after it left goes into the offset (see UDPSendTime). Null for NTPv4
        /// over SSH in the basic mode, where section 10.6 of the white paper "NTS Key
        /// Establishment over SSH" has T1 read right before the write and the echo is it.
        /// </para>
        /// <para>
        /// It matters most in the RFC 9769 interleaved mode, where the two are not even close:
        /// Figure 1 of § 2 has an interleaved request carry the transmit timestamp of the
        /// <em>previous</em> request, so a server answering such a request in the basic mode
        /// echoes an origin one exchange old — the figure's last column shows exactly that, a
        /// response with origin t5 to a request sent at t9. An offset computed from it is wrong
        /// by however long the poll interval is.
        /// </para>
        /// <para>
        /// § 6 then makes the field a nonce outright, recommending that a client randomize all
        /// its bits. After that the echo is not a timestamp at all and this is the only T1 there
        /// is.
        /// </para>
        /// </remarks>
        public UInt64?                     RequestTransmitTimestamp { get; } = RequestTransmitTimestamp;

        /// <summary>
        /// The client's own clock when the response arrived, T4 as a date rather than as the
        /// 64 bits on the wire, from the same reading as <see cref="DestinationTimestamp"/>.
        /// </summary>
        /// <remarks>
        /// The context the era of T1 to T4 is resolved against in <see cref="ClockOffset"/> and
        /// <see cref="RoundTripDelay"/>. Without it they fell back to the machine's own clock,
        /// which is not the clock a client given a TimeProvider stamped its timestamps from.
        /// Null where the packet was not received by a client, and then that fallback is used.
        /// </remarks>
        public DateTime?                   DestinationTime          { get; } = DestinationTime;

        /// <summary>
        /// High-resolution round-trip time measured via Stopwatch.
        /// </summary>
        public TimeSpan?                   StopwatchRoundTripTime
        {
            get
            {

                if (!SendStopwatchTimestamp.HasValue ||
                    !ReceiveStopwatchTimestamp.HasValue)
                {
                    return null;
                }

                return TimeSpan.FromTicks(
                           (Int64) ((ReceiveStopwatchTimestamp.Value - SendStopwatchTimestamp.Value) *
                                    ((Double) TimeSpan.TicksPerSecond / Stopwatch.Frequency))
                       );

            }
        }

        /// <summary>
        /// Clock offset according to RFC 5905:
        /// theta = ((T2 - T1) + (T3 - T4)) / 2.
        /// </summary>
        public TimeSpan?                   ClockOffset
        {
            get
            {

                if (!TransmitTimestamp.HasValue ||
                    !DestinationTimestamp.HasValue)
                {
                    return null;
                }

                // The client's own record of when the request went out, falling back to the
                // server's echo of it. They differ only in the interleaved mode, and there the
                // echo cannot be used — see RequestTransmitTimestamp.
                // The era of each is resolved against the client's own clock at T4 - see
                // DestinationTime - and NTPTimestampToDateTime keeps that from reaching back
                // before EraFloor, so that a clock reset to 1970 still places the server's time
                // after 2036 where it is.
                var t1 = NTPTimestampToDateTime(RequestTransmitTimestamp ?? OriginateTimestamp, DestinationTime);
                var t2 = NTPTimestampToDateTime(ReceiveTimestamp,                               DestinationTime);
                var t3 = NTPTimestampToDateTime(TransmitTimestamp.Value,                        DestinationTime);
                var t4 = NTPTimestampToDateTime(DestinationTimestamp.Value,                     DestinationTime);

                return TimeSpan.FromTicks(
                           ((t2 - t1).Ticks + (t3 - t4).Ticks) / 2
                       );

            }
        }

        /// <summary>
        /// Round-trip delay according to RFC 5905:
        /// delta = (T4 - T1) - (T3 - T2).
        /// </summary>
        public TimeSpan?                   RoundTripDelay
        {
            get
            {

                if (!TransmitTimestamp.HasValue ||
                    !DestinationTimestamp.HasValue)
                {
                    return null;
                }

                // The client's own record of when the request went out, falling back to the
                // server's echo of it. They differ only in the interleaved mode, and there the
                // echo cannot be used — see RequestTransmitTimestamp.
                // The era of each is resolved against the client's own clock at T4 - see
                // DestinationTime - and NTPTimestampToDateTime keeps that from reaching back
                // before EraFloor, so that a clock reset to 1970 still places the server's time
                // after 2036 where it is.
                var t1 = NTPTimestampToDateTime(RequestTransmitTimestamp ?? OriginateTimestamp, DestinationTime);
                var t2 = NTPTimestampToDateTime(ReceiveTimestamp,                               DestinationTime);
                var t3 = NTPTimestampToDateTime(TransmitTimestamp.Value,                        DestinationTime);
                var t4 = NTPTimestampToDateTime(DestinationTimestamp.Value,                     DestinationTime);

                return (t4 - t1) - (t3 - t2);

            }
        }

        /// <summary>
        /// The optional NTP request that led to this response.
        /// </summary>
        public NTPPacket?                  Request                { get; } = Request;

        /// <summary>
        /// The optional byte representation of the response.
        /// </summary>
        public Byte[]?                     ResponseBytes          { get; } = ResponseBytes;

        /// <summary>
        /// An optional error message.
        /// </summary>
        public String?                     ErrorMessage           { get; } = ErrorMessage;

        #endregion

        #region Constructor(s)

        #region NTPPacket(NTPPacket,    Extensions = null)

        public NTPPacket(NTPPacket                   NTPPacket,
                         IEnumerable<NTPExtension>?  Extensions   = null)

            : this(NTPPacket.LI,
                   NTPPacket.VN,
                   NTPPacket.Mode,
                   NTPPacket.Stratum,
                   NTPPacket.Poll,
                   NTPPacket.Precision,
                   NTPPacket.RootDelay,
                   NTPPacket.RootDispersion,
                   NTPPacket.ReferenceIdentifier,
                   NTPPacket.ReferenceTimestamp,
                   NTPPacket.OriginateTimestamp,
                   NTPPacket.ReceiveTimestamp,
                   NTPPacket.TransmitTimestamp,
                   Extensions,
                   NTPPacket.KeyId,
                   NTPPacket.MessageDigest,
                   NTPPacket.DestinationTimestamp,
                   NTPPacket.Request,
                   NTPPacket.ResponseBytes,
                   NTPPacket.ErrorMessage,
                   NTPPacket.SendStopwatchTimestamp,
                   NTPPacket.ReceiveStopwatchTimestamp)

        {

        }

        #endregion

        #region NTPPacket(ErrorMessage, Extensions = null)

        public NTPPacket(String ErrorMessage)

            : this(0,
                   0,
                   0,
                   0,
                   0,
                   0,
                   0,
                   0,
                   ReferenceIdentifier.Zero,
                   0,
                   0,
                   0,
                   0,
                   [])

        {

            this.ErrorMessage = ErrorMessage;

        }

        #endregion

        #endregion


        #region WriteHeaderTo(Destination)

        /// <summary>
        /// Write the 48-byte big-endian NTP header directly into the given span.
        /// </summary>
        /// <param name="Destination">A destination span of at least 48 bytes.</param>
        public void WriteHeaderTo(Span<Byte> Destination)
        {

            if (Destination.Length < 48)
                throw new ArgumentException($"Destination span ({Destination.Length} bytes) is shorter than the 48-byte NTP header!",
                                            nameof(Destination));

            // Byte 0: LI (2 Bit), VN (3 Bit), Mode (3 Bit)
            Destination[0] = (Byte) (((LI & 0x03) << 6) | ((VN & 0x07) << 3) | (Mode & 0x07));
            Destination[1] = Stratum;
            Destination[2] = Poll;
            Destination[3] = (Byte) Precision;

            BinaryPrimitives.WriteUInt32BigEndian(Destination.Slice( 4, 4), RootDelay);
            BinaryPrimitives.WriteUInt32BigEndian(Destination.Slice( 8, 4), RootDispersion);
            BinaryPrimitives.WriteUInt32BigEndian(Destination.Slice(12, 4), ReferenceIdentifier.Integer);
            BinaryPrimitives.WriteUInt64BigEndian(Destination.Slice(16, 8), ReferenceTimestamp);
            BinaryPrimitives.WriteUInt64BigEndian(Destination.Slice(24, 8), OriginateTimestamp);
            BinaryPrimitives.WriteUInt64BigEndian(Destination.Slice(32, 8), ReceiveTimestamp);
            BinaryPrimitives.WriteUInt64BigEndian(Destination.Slice(40, 8), TransmitTimestamp ?? GetCurrentNTPTimestamp());

        }

        #endregion

        #region ToByteArray(SkipExtensions = false)

        /// <summary>
        /// Get a binary of the NTP request (big-endian).
        /// </summary>
        public Byte[] ToByteArray(Boolean SkipExtensions = false)
        {

            var totalLength = 48;

            if (!SkipExtensions)
            {
                if (Extensions is IReadOnlyList<NTPExtension> extensionList)
                {
                    for (var i = 0; i < extensionList.Count; i++)
                        totalLength += extensionList[i].Length;
                }
                else
                {
                    foreach (var extension in Extensions)
                        totalLength += extension.Length;
                }
            }

            var buffer = new Byte[totalLength];
            WriteHeaderTo(buffer);

            if (totalLength > 48)
            {
                var offset = 48;

                if (Extensions is IReadOnlyList<NTPExtension> extensionList)
                {
                    for (var i = 0; i < extensionList.Count; i++)
                    {
                        var extension = extensionList[i];
                        extension.WriteTo(buffer.AsSpan(offset, extension.Length));
                        offset += extension.Length;
                    }
                }
                else
                {
                    foreach (var extension in Extensions)
                    {
                        extension.WriteTo(buffer.AsSpan(offset, extension.Length));
                        offset += extension.Length;
                    }
                }
            }

            return buffer;

        }

        #endregion

        #region (static) GetCurrentNTPTimestamp(TimeProvider)

        /// <summary>
        /// Read the given clock and convert it to the 64-bit NTP format.
        /// </summary>
        /// <param name="TimeProvider">The clock to read.</param>
        public static UInt64 GetCurrentNTPTimestamp(TimeProvider TimeProvider)

            => GetCurrentNTPTimestamp(TimeProvider.GetUtcNow().UtcDateTime);

        #endregion

        #region (static) GetCurrentNTPTimestamp(Timestamp = null)

        /// <summary>
        /// Converts Timestamp.Now to a 64-bit NTP time format (seconds since 1900).
        /// The upper 32 bits contain the seconds, the lower 32 bits the fraction of a second as 32-bit fixed-point (2^32 is 1 second).
        /// </summary>
        /// <param name="Timestamp">An optional timestamp (UTC) to be converted to a NTP timestamp.</param>
        public static UInt64 GetCurrentNTPTimestamp(DateTime? Timestamp = null)
        {

            var now        = Timestamp ?? Illias.Timestamp.Now;
            var ticks      = (now - NTPEpoch).Ticks;

            var seconds    = ticks / TimeSpan.TicksPerSecond;
            var remainder  = ticks % TimeSpan.TicksPerSecond;

            if (remainder < 0)
            {
                seconds--;
                remainder += TimeSpan.TicksPerSecond;
            }

            // Computed in integers rather than through a Double. The 64-bit format resolves to
            // roughly 233 ps, and a Double carries only 53 bits of mantissa, so routing the
            // fraction through one discarded everything below about a microsecond.
            var fraction   = (UInt64) remainder * 0x100000000UL / (UInt64) TimeSpan.TicksPerSecond;

            // Truncating the seconds to 32 bits *is* the era wrap: RFC 5905 § 6 puts only the
            // low 32 bits on the wire and leaves the era to be recovered from context.
            return ((UInt64) (UInt32) seconds << 32) | (UInt32) fraction;

        }

        #endregion


        #region (protected) ReadUInt64(Buffer, Offset)

        protected static UInt64 ReadUInt64(Byte[] Buffer, Int32 Offset)

            => BinaryPrimitives.ReadUInt64BigEndian(Buffer.AsSpan(Offset, 8));

        protected static UInt64 ReadUInt64(ReadOnlySpan<Byte> Buffer, Int32 Offset)

            => BinaryPrimitives.ReadUInt64BigEndian(Buffer.Slice(Offset, 8));

        #endregion


        #region NTPTimestampToDateTime(NTPTimestamp, TimeProvider)

        /// <summary>
        /// Convert a 64-bit NTP timestamp to a DateTime (UTC), resolving its era against the
        /// given clock rather than the ambient one.
        /// </summary>
        public static DateTime NTPTimestampToDateTime(UInt64        NTPTimestamp,
                                                      TimeProvider  TimeProvider)

            => NTPTimestampToDateTime(NTPTimestamp,
                                      TimeProvider.GetUtcNow().UtcDateTime);

        #endregion

        #region NTPTimestampToDateTime(ntpTimestamp)

        /// <summary>
        /// Converts a 64-bit NTP timestamp to a DateTime (UTC).
        /// </summary>
        public static DateTime NTPTimestampToDateTime(UInt64     NTPTimestamp,
                                                     DateTime?  ApproximateTime = null)
        {

            // Zero is not a time. RFC 5905 uses it for "unspecified" — an unsynchronized
            // server's reference timestamp, or an origin timestamp on a request that answered
            // nothing — so it must not be dragged into a nearby era.
            if (NTPTimestamp == 0)
                return NTPEpoch;

            var secondsOnTheWire  = (Int64)  (NTPTimestamp >> 32);
            var fraction          = (UInt64) (UInt32) NTPTimestamp;

            // RFC 5905 § 6: the wire carries only the low 32 bits of the second count, which
            // wraps every 136 years — first on 2036-02-07T06:28:16Z. The era has to come from
            // context, and the context available here is roughly when the timestamp was
            // generated: pick the era that places it nearest that instant. Within ±68 years
            // this is unambiguous, and no NTP timestamp worth reading is further out.
            var reference         = ApproximateTime ?? Illias.Timestamp.Now;

            // A clock earlier than EraFloor is a clock that has not been set yet.
            if (reference < EraFloor)
                reference = EraFloor;
            var referenceSeconds  = (Int64) (reference - NTPEpoch).TotalSeconds;

            var era               = (Int64) Math.Round((Double) (referenceSeconds - secondsOnTheWire) / SecondsPerEra);
            var absoluteSeconds   = secondsOnTheWire + era * SecondsPerEra;

            var ticks             = absoluteSeconds * TimeSpan.TicksPerSecond +
                                    (Int64) (fraction * (UInt64) TimeSpan.TicksPerSecond / 0x100000000UL);

            // A timestamp whose era lands outside DateTime's range says more about the sender
            // than about the clock; report it in era 0 rather than throwing.
            if (ticks < 0 || ticks > DateTime.MaxValue.Ticks - NTPEpoch.Ticks)
                return NTPEpoch.AddTicks(secondsOnTheWire * TimeSpan.TicksPerSecond +
                                         (Int64) (fraction * (UInt64) TimeSpan.TicksPerSecond / 0x100000000UL));

            return NTPEpoch.AddTicks(ticks);

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => ErrorMessage is not null
                   ? ErrorMessage
                   : $"{TransmitTimestamp}, stratum: {Stratum}";

        #endregion

    }

}
