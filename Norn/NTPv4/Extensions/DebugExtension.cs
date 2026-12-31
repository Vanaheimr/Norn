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

using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTP
{

    public class DebugExtension : NTPExtension
    {

        #region Properties

        public String  Text    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new debug extension.
        /// </summary>
        /// <param name="Text">The text, padded with zeros to at least 16 octets.</param>
        /// <param name="Authenticated">Whether the extension is authenticated.</param>
        /// <param name="Encrypted">Whether the extension is encrypted.</param>
        public DebugExtension(String   Text,
                              Boolean  Authenticated   = false,
                              Boolean  Encrypted       = false)

            : this(Text,
                   Text.ToUTF8Bytes().Pad(16),
                   Authenticated,
                   Encrypted)

        { }


        /// <summary>
        /// A received debug extension: its value is what was received, not the text encoded
        /// again. Octets that are not UTF-8 are read as U+FFFD, and each of those takes three
        /// octets to write, so what fitted into the field when it came need not fit any more.
        /// </summary>
        private DebugExtension(String   Text,
                               Byte[]   Value,
                               Boolean  Authenticated,
                               Boolean  Encrypted)

            : base(ExtensionTypes.Debug,
                   Value,
                   Authenticated,
                   Encrypted)

        {

            this.Text = Text;

        }

        #endregion


        public static Boolean TryParse(Byte[]                                    Data,
                                       [NotNullWhen(true)]  out DebugExtension?  DebugExtension,
                                       [NotNullWhen(false)] out String?          ErrorResponse,
                                       Boolean                                   Authenticated   = false,
                                       Boolean                                   Encrypted       = false)
        {

            ErrorResponse  = null;
            DebugExtension = null;

            // The limits of the field, which its constructor throws for.
            if (Data.Length < (Encrypted ? 0 : 12) ||
                Data.Length > UInt16.MaxValue - 7)
            {
                ErrorResponse = $"A debug extension field does not carry {Data.Length} octets!";
                return false;
            }

            DebugExtension = new DebugExtension(
                                 Data.TakeWhile(c => c != 0x00).ToUTF8String(),
                                 Data,
                                 Authenticated,
                                 Encrypted
                             );

            return true;

        }

    }

}
