#!/usr/bin/env python
"""
oledump_secure.py — Security-hardened fork of oledump.py by Didier Stevens.
Original: https://github.com/DidierStevens/DidierStevensSuite/blob/master/oledump.py

Security modifications applied (marked [SECURITY]):
  1. exec()-based plugin/decoder loading completely removed (RCE surface)
  2. MALWARE_PASSWORD hardcoded — --password CLI option removed
  3. MAX_DECOMPRESSED_SIZE = 50 MB cap added to Decompress() and HeuristicZlibDecompress()
  4. Directory-walk branch removed from YARACompile() (YARA not exposed via MCP anyway)
  5. -p, --plugindir, --pluginoptions, -D, --decoderdir, --decoderoptions, --password
     CLI options removed from Main()

Removed symbols: cPluginParent, cPluginParentOle, AddPlugin, GetScriptPath,
                 LoadPlugins, AddDecoder, LoadDecoders, ExpandFilenameArguments

Retained (used internally by YARA path): cDecoderParent, cIdentity, DecodeFunction
"""

import optparse
import sys
import math
import os
import binascii
import xml.dom.minidom
import zlib
import hashlib
import textwrap
import re
import string
import codecs
import json
import struct
import datetime
import collections

if sys.version_info[0] >= 3:
    from io import StringIO
else:
    from cStringIO import StringIO
if sys.version_info[0] >= 3:
    from io import BytesIO as DataIO
else:
    from cStringIO import StringIO as DataIO

try:
    import yara
except ImportError:
    pass

try:
    import olefile
except ImportError:
    print('This program requires module olefile.')
    print('Install with: pip install olefile')
    exit(-1)

try:
    from oletools.common.clsid import KNOWN_CLSIDS
except ImportError:
    KNOWN_CLSIDS = {}

try:
    import pyzipper as zipfile
except ImportError:
    import zipfile

# ── Constants ──────────────────────────────────────────────────────────────────
dumplinelength  = 16
OLEFILE_MAGIC   = b'\xD0\xCF\x11\xE0'
ACTIVEMIME_MAGIC = b'ActiveMime'
REGEX_STANDARD  = b'[\x09\x20-\x7E]'

# [SECURITY] Hardcoded — not overridable by caller
MALWARE_PASSWORD = 'infected'

# [SECURITY] Decompression bomb protection
MAX_DECOMPRESSED_SIZE = 50 * 1024 * 1024   # 50 MB

# [SECURITY] Empty — LoadDecoders removed; kept so YARA path compiles cleanly
decoders = []


# ── Python 2/3 helpers ─────────────────────────────────────────────────────────
def C2BIP3(string):
    if sys.version_info[0] > 2:
        if type(string) == bytes:
            return string
        else:
            return bytes([ord(x) for x in string])
    else:
        return string

def C2SIP3(string):
    if sys.version_info[0] > 2:
        if type(string) == bytes:
            return ''.join([chr(x) for x in string])
        else:
            return string
    else:
        return string

def CIC(expression):
    if callable(expression):
        return expression()
    else:
        return expression

def IFF(expression, valueTrue, valueFalse):
    if expression:
        return CIC(valueTrue)
    else:
        return CIC(valueFalse)

def P23Ord(value):
    if type(value) == int:
        return value
    else:
        return ord(value)

def P23Chr(value):
    if type(value) == int:
        return chr(value)
    else:
        return value

def File2String(filename):
    try:
        f = open(filename, 'rb')
    except:
        return None
    try:
        return f.read()
    except:
        return None
    finally:
        f.close()

def File2Strings(filename):
    try:
        f = open(filename, 'r')
    except:
        return None
    try:
        return map(lambda line: line.rstrip('\n'), f.readlines())
    except:
        return None
    finally:
        f.close()

def ProcessAt(argument):
    if argument.startswith('@'):
        strings = File2Strings(argument[1:])
        if strings is None:
            raise Exception('Error reading %s' % argument)
        else:
            return strings
    else:
        return [argument]


# ── Dump helpers ───────────────────────────────────────────────────────────────
class cDump():
    def __init__(self, data, prefix='', offset=0, dumplinelength=16):
        self.data = data
        self.prefix = prefix
        self.offset = offset
        self.dumplinelength = dumplinelength

    def HexDump(self):
        oDumpStream = self.cDumpStream(self.prefix)
        hexDump = ''
        for i, b in enumerate(self.data):
            if i % self.dumplinelength == 0 and hexDump != '':
                oDumpStream.Addline(hexDump)
                hexDump = ''
            hexDump += IFF(hexDump == '', '', ' ') + '%02X' % self.C2IIP2(b)
        oDumpStream.Addline(hexDump)
        return oDumpStream.Content()

    def CombineHexAscii(self, hexDump, asciiDump):
        if hexDump == '':
            return ''
        countSpaces = 3 * (self.dumplinelength - len(asciiDump))
        if len(asciiDump) <= self.dumplinelength / 2:
            countSpaces += 1
        return hexDump + '  ' + (' ' * countSpaces) + asciiDump

    def HexAsciiDump(self, rle=False):
        oDumpStream = self.cDumpStream(self.prefix)
        position = ''
        hexDump = ''
        asciiDump = ''
        previousLine = None
        countRLE = 0
        for i, b in enumerate(self.data):
            b = self.C2IIP2(b)
            if i % self.dumplinelength == 0:
                if hexDump != '':
                    line = self.CombineHexAscii(hexDump, asciiDump)
                    if not rle or line != previousLine:
                        if countRLE > 0:
                            oDumpStream.Addline('* %d 0x%02x' % (countRLE, countRLE * self.dumplinelength))
                        oDumpStream.Addline(position + line)
                        countRLE = 0
                    else:
                        countRLE += 1
                    previousLine = line
                position = '%08X:' % (i + self.offset)
                hexDump = ''
                asciiDump = ''
            if i % self.dumplinelength == self.dumplinelength / 2:
                hexDump += ' '
            hexDump += ' %02X' % b
            asciiDump += IFF(b >= 32 and b < 127, chr(b), '.')
        if countRLE > 0:
            oDumpStream.Addline('* %d 0x%02x' % (countRLE, countRLE * self.dumplinelength))
        oDumpStream.Addline(self.CombineHexAscii(position + hexDump, asciiDump))
        return oDumpStream.Content()

    def Base64Dump(self, nowhitespace=False):
        encoded = binascii.b2a_base64(self.data)
        if nowhitespace:
            return encoded
        oDumpStream = self.cDumpStream(self.prefix)
        length = 64
        for i in range(0, len(encoded), length):
            oDumpStream.Addline(encoded[0+i:length+i])
        return oDumpStream.Content()

    class cDumpStream():
        def __init__(self, prefix=''):
            self.oStringIO = StringIO()
            self.prefix = prefix

        def Addline(self, line):
            if line != '':
                self.oStringIO.write(self.prefix + line + '\n')

        def Content(self):
            return self.oStringIO.getvalue()

    @staticmethod
    def C2IIP2(data):
        if sys.version_info[0] > 2:
            return data
        else:
            return P23Ord(data)

def HexDump(data):
    return cDump(data, dumplinelength=dumplinelength).HexDump()

def HexAsciiDump(data, rle=False):
    return cDump(data, dumplinelength=dumplinelength).HexAsciiDump(rle=rle)

def Translate(expression):
    return lambda x: x.decode(expression)

def ExtractStringsASCII(data):
    regex = REGEX_STANDARD + b'{%d,}'
    return re.findall(regex % 4, data)

def ExtractStringsUNICODE(data):
    regex = b'((' + REGEX_STANDARD + b'\x00){%d,})'
    return [foundunicodestring.replace(b'\x00', b'') for foundunicodestring, dummy in re.findall(regex % 4, data)]

def ExtractStrings(data):
    return ExtractStringsASCII(data) + ExtractStringsUNICODE(data)

def DumpFunctionStrings(data):
    return b''.join([extractedstring + b'\n' for extractedstring in ExtractStrings(data)])

def StdoutWriteChunked(data):
    if sys.version_info[0] > 2:
        sys.stdout.buffer.write(C2BIP3(data))
    else:
        while data != '':
            sys.stdout.write(data[0:10000])
            try:
                sys.stdout.flush()
            except IOError:
                return
            data = data[10000:]

def PrintableName(fname, orphan=0):
    if orphan == 1:
        return 'Orphan: ' + repr(fname)
    else:
        return repr('/'.join(fname))


# ── VBA decompression ──────────────────────────────────────────────────────────
def ParseTokenSequence(data):
    flags = P23Ord(data[0])
    data = data[1:]
    result = []
    for mask in [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]:
        if len(data) > 0:
            if flags & mask:
                result.append(data[0:2])
                data = data[2:]
            else:
                result.append(data[0])
                data = data[1:]
    return result, data

def OffsetBits(data):
    numberOfBits = int(math.ceil(math.log(len(data), 2)))
    if numberOfBits < 4:
        numberOfBits = 4
    elif numberOfBits > 12:
        numberOfBits = 12
    return numberOfBits

def Bin(number):
    result = bin(number)[2:]
    while len(result) < 16:
        result = '0' + result
    return result

def DecompressChunk(compressedChunk):
    if len(compressedChunk) < 2:
        return None, None
    header = P23Ord(compressedChunk[0]) + P23Ord(compressedChunk[1]) * 0x100
    size = (header & 0x0FFF) + 3
    flagCompressed = header & 0x8000
    data = compressedChunk[2:2 + size - 2]

    if flagCompressed == 0:
        return data.decode(errors='ignore'), compressedChunk[size:]

    decompressedChunk = ''
    while len(data) != 0:
        tokens, data = ParseTokenSequence(data)
        for token in tokens:
            if type(token) == int:
                decompressedChunk += chr(token)
            elif len(token) == 1:
                decompressedChunk += token
            else:
                if decompressedChunk == '':
                    return None, None
                numberOfOffsetBits = OffsetBits(decompressedChunk)
                copyToken = P23Ord(token[0]) + P23Ord(token[1]) * 0x100
                offset = 1 + (copyToken >> (16 - numberOfOffsetBits))
                length = 3 + (((copyToken << numberOfOffsetBits) & 0xFFFF) >> numberOfOffsetBits)
                copy = decompressedChunk[-offset:]
                copy = copy[0:length]
                lengthCopy = len(copy)
                while length > lengthCopy:
                    if length - lengthCopy >= lengthCopy:
                        copy += copy[0:lengthCopy]
                        length -= lengthCopy
                    else:
                        copy += copy[0:length - lengthCopy]
                        length -= length - lengthCopy
                decompressedChunk += copy
    return decompressedChunk, compressedChunk[size:]

def Decompress(compressedData, replace=True):
    if P23Ord(compressedData[0]) != 1:
        return (False, None)
    remainder = compressedData[1:]
    decompressed = ''
    while len(remainder) != 0:
        decompressedChunk, remainder = DecompressChunk(remainder)
        if decompressedChunk is None:
            return (False, decompressed)
        decompressed += decompressedChunk
        # [SECURITY] Decompression bomb protection
        if len(decompressed) > MAX_DECOMPRESSED_SIZE:
            return (False, decompressed)
    if replace:
        return (True, decompressed.replace('\r\n', '\n'))
    else:
        return (True, decompressed)

def FindCompression(data):
    return data.find(b'\x00Attribut\x00e ')

def SearchAndDecompressSub(data):
    position = FindCompression(data)
    if position == -1:
        return (False, '')
    else:
        compressedData = data[position - 3:]
    return Decompress(compressedData)

def SkipAttributes(text):
    oAttribute = re.compile('^Attribute VB_.+? = [^\n]+\n')
    while True:
        oMatch = oAttribute.match(text)
        if oMatch is None:
            break
        text = text[len(oMatch.group()):]
    return text

def SearchAndDecompress(data, ifError='Error: unable to decompress\n', skipAttributes=False):
    result, decompress = SearchAndDecompressSub(data)
    if result or ifError is None:
        if skipAttributes:
            return SkipAttributes(decompress)
        else:
            return decompress
    else:
        return ifError


# ── Binary read helpers ────────────────────────────────────────────────────────
def ReadWORD(data):
    if len(data) < 2:
        return None, None
    return P23Ord(data[0]) + P23Ord(data[1]) * 0x100, data[2:]

def ReadDWORD(data):
    if len(data) < 4:
        return None, None
    return (P23Ord(data[0]) + P23Ord(data[1]) * 0x100 +
            P23Ord(data[2]) * 0x10000 + P23Ord(data[3]) * 0x1000000), data[4:]

def ReadNullTerminatedString(data):
    position = data.find(b'\x00')
    if position == -1:
        return None, None
    return data[:position], data[position + 1:]

def ExtractOle10Native(data):
    size, data = ReadDWORD(data)
    if size is None: return []
    dummy, data = ReadWORD(data)
    if dummy is None: return []
    filename, data = ReadNullTerminatedString(data)
    if filename is None: return []
    pathname, data = ReadNullTerminatedString(data)
    if pathname is None: return []
    dummy, data = ReadDWORD(data)
    if dummy is None: return []
    dummy, data = ReadDWORD(data)
    if dummy is None: return []
    temppathname, data = ReadNullTerminatedString(data)
    if temppathname is None: return []
    sizeEmbedded, data = ReadDWORD(data)
    if sizeEmbedded is None: return []
    if len(data) < sizeEmbedded: return []
    return [filename, pathname, temppathname, data[:sizeEmbedded]]

def Extract(data):
    result = ExtractOle10Native(data)
    if result == []:
        return 'Error: extraction failed'
    return result[3]

def GenerateMAGIC(data):
    return (binascii.b2a_hex(data) + b' ' +
            b''.join([IFF(P23Ord(c) >= 32 and P23Ord(c) < 127,
                          C2BIP3(P23Chr(c)), b'.') for c in data]))

def Info(data):
    result = ExtractOle10Native(data)
    if result == []:
        return 'Error: extraction failed'
    return ('String 1: %s\nString 2: %s\nString 3: %s\n'
            'Size embedded file: %d\nMD5 embedded file: %s\n'
            'SHA256 embedded file: %s\nMAGIC:  %s\nHeader: %s\n' % (
                result[0], result[1], result[2],
                len(result[3]),
                hashlib.md5(result[3]).hexdigest(),
                hashlib.sha256(result[3]).hexdigest(),
                GenerateMAGIC(result[3][0:4]),
                GenerateMAGIC(result[3][0:16])))

def IfWIN32SetBinary(io):
    if sys.platform == 'win32':
        import msvcrt
        msvcrt.setmode(io.fileno(), os.O_BINARY)


# ── Decoder stubs (kept for YARA path; LoadDecoders removed) ──────────────────
class cDecoderParent():
    pass

class cIdentity(cDecoderParent):
    name = 'Identity function decoder'

    def __init__(self, stream, options):
        self.stream = stream
        self.options = options
        self.available = True

    def Available(self):
        return self.available

    def Decode(self):
        self.available = False
        return self.stream

    def Name(self):
        return ''

def DecodeFunction(decoders, options, stream):
    if decoders == []:
        return stream
    return decoders[0](stream, options.decoderoptions).Decode()


# ── Macro analysis ─────────────────────────────────────────────────────────────
def MacrosContainsOnlyAttributesOrOptions(stream):
    lines = SearchAndDecompress(stream).split('\n')
    for line in [line.strip() for line in lines]:
        if line != '' and not line.startswith('Attribute ') and not line == 'Option Explicit':
            return False
    return True


# ── Codepage lookup ────────────────────────────────────────────────────────────
dCodepages = {
    37: 'IBM EBCDIC US-Canada', 437: 'OEM United States',
    850: 'OEM Multilingual Latin 1; Western European (DOS)',
    1200: 'Unicode UTF-16, little endian byte order',
    1250: 'ANSI Central European; Central European (Windows)',
    1251: 'ANSI Cyrillic; Cyrillic (Windows)',
    1252: 'ANSI Latin 1; Western European (Windows)',
    1253: 'ANSI Greek; Greek (Windows)',
    1254: 'ANSI Turkish; Turkish (Windows)',
    1255: 'ANSI Hebrew; Hebrew (Windows)',
    1256: 'ANSI Arabic; Arabic (Windows)',
    1257: 'ANSI Baltic; Baltic (Windows)',
    1258: 'ANSI/OEM Vietnamese; Vietnamese (Windows)',
    65000: 'Unicode (UTF-7)', 65001: 'Unicode (UTF-8)',
}

def LookupCodepage(codepage):
    if codepage in dCodepages:
        return dCodepages[codepage]
    else:
        return ''

def MyRepr(stringArg):
    stringRepr = repr(stringArg)
    if "'" + stringArg + "'" != stringRepr:
        return stringRepr
    else:
        return stringArg

def FindAll(data, sub):
    result = []
    start = 0
    while True:
        position = data.find(sub, start)
        if position == -1:
            return result
        result.append(position)
        start = position + 1


# ── cStruct ────────────────────────────────────────────────────────────────────
class cStruct(object):
    def __init__(self, data):
        self.data = data
        self.originaldata = data

    def UnpackSub(self, format):
        if format.endswith('z'):
            format = format[:-1]
            sz = True
        else:
            sz = False
        formatsize = struct.calcsize(format)
        if len(self.data) < formatsize:
            raise Exception('Not enough data')
        tounpack = self.data[:formatsize]
        self.data = self.data[formatsize:]
        result = struct.unpack(format, tounpack)
        if sz:
            result = result + (self.GetString0(),)
        return result

    def Unpack(self, format):
        result = self.UnpackSub(format)
        if len(result) == 1:
            return result[0]
        else:
            return result

    def UnpackNamedtuple(self, format, typename, field_names):
        namedTuple = collections.namedtuple(typename, field_names)
        result = self.UnpackSub(format)
        return namedTuple(*result)

    def Truncate(self, length):
        self.data = self.data[:length]

    def GetBytes(self, length=None):
        if length is None:
            length = len(self.data)
        result = self.data[:length]
        if len(result) < length:
            raise Exception('Not enough data')
        self.data = self.data[length:]
        return result

    def GetString(self, format):
        stringLength = self.Unpack(format)
        return self.GetBytes(stringLength)

    def Length(self):
        return len(self.data)

    def GetString0(self):
        position = self.data.find(b'\x00')
        if position == -1:
            raise Exception('Missing NUL byte')
        result = self.data[:position]
        self.data = self.data[position + 1:]
        return result


# ── Decompression ──────────────────────────────────────────────────────────────
def HeuristicZlibDecompress(data):
    for position in FindAll(data, b'\x78'):
        try:
            # [SECURITY] Hard cap via decompressobj to prevent decompression bombs
            obj = zlib.decompressobj()
            result = obj.decompress(data[position:], MAX_DECOMPRESSED_SIZE)
            return result
        except Exception:
            pass
    return data

def HeuristicDecompress(data):
    status, decompresseddata = Decompress(data, False)
    if status:
        return C2BIP3(decompresseddata)
    else:
        return HeuristicZlibDecompress(data)


# ── Cut argument parser ────────────────────────────────────────────────────────
CUTTERM_NOTHING  = 0
CUTTERM_POSITION = 1
CUTTERM_FIND     = 2
CUTTERM_LENGTH   = 3

def Replace(string, dReplacements):
    if string in dReplacements:
        return dReplacements[string]
    else:
        return string

def ParseInteger(argument):
    sign = 1
    if argument.startswith('+'):
        argument = argument[1:]
    elif argument.startswith('-'):
        argument = argument[1:]
        sign = -1
    if argument.startswith('0x'):
        return sign * int(argument[2:], 16)
    else:
        return sign * int(argument)

def ParseCutTerm(argument):
    if argument == '':
        return CUTTERM_NOTHING, None, ''
    oMatch = re.match(r'\-?0x([0-9a-f]+)', argument, re.I)
    if oMatch is None:
        oMatch = re.match(r'\-?(\d+)', argument)
    else:
        value = int(oMatch.group(1), 16)
        if argument.startswith('-'):
            value = -value
        return CUTTERM_POSITION, value, argument[len(oMatch.group(0)):]
    if oMatch is None:
        oMatch = re.match(r'\[([0-9a-f]+)\](\d+)?([+-](?:0x[0-9a-f]+|\d+))?', argument, re.I)
    else:
        value = int(oMatch.group(1))
        if argument.startswith('-'):
            value = -value
        return CUTTERM_POSITION, value, argument[len(oMatch.group(0)):]
    if oMatch is None:
        oMatch = re.match(r"\[u?\'(.+?)\'\](\d+)?([+-](?:0x[0-9a-f]+|\d+))?", argument)
    else:
        if len(oMatch.group(1)) % 2 == 1:
            raise Exception('Uneven length hexadecimal string')
        else:
            return CUTTERM_FIND, (binascii.a2b_hex(oMatch.group(1)),
                                  int(Replace(oMatch.group(2), {None: '1'})),
                                  ParseInteger(Replace(oMatch.group(3), {None: '0'}))), \
                   argument[len(oMatch.group(0)):]
    if oMatch is None:
        return None, None, argument
    else:
        if argument.startswith("[u'"):
            searchtext = oMatch.group(1).decode('unicode_escape').encode('utf16')[2:]
        else:
            searchtext = oMatch.group(1)
        return CUTTERM_FIND, (searchtext,
                              int(Replace(oMatch.group(2), {None: '1'})),
                              ParseInteger(Replace(oMatch.group(3), {None: '0'}))), \
               argument[len(oMatch.group(0)):]

def ParseCutArgument(argument):
    type, value, remainder = ParseCutTerm(argument.strip())
    if type == CUTTERM_NOTHING:
        return CUTTERM_NOTHING, None, CUTTERM_NOTHING, None
    elif type is None:
        if remainder.startswith(':'):
            typeLeft  = CUTTERM_NOTHING
            valueLeft = None
            remainder = remainder[1:]
        else:
            return None, None, None, None
    else:
        typeLeft  = type
        valueLeft = value
        if typeLeft == CUTTERM_POSITION and valueLeft < 0:
            return None, None, None, None
        if typeLeft == CUTTERM_FIND and valueLeft[1] == 0:
            return None, None, None, None
        if remainder.startswith(':'):
            remainder = remainder[1:]
        else:
            return None, None, None, None
    type, value, remainder = ParseCutTerm(remainder)
    if type == CUTTERM_POSITION and remainder == 'l':
        return typeLeft, valueLeft, CUTTERM_LENGTH, value
    elif type is None or remainder != '':
        return None, None, None, None
    elif type == CUTTERM_FIND and value[1] == 0:
        return None, None, None, None
    else:
        return typeLeft, valueLeft, type, value

def Find(data, value, nth, startposition=-1):
    position = startposition
    while nth > 0:
        position = data.find(value, position + 1)
        if position == -1:
            return -1
        nth -= 1
    return position

def CutData(stream, cutArgument):
    if cutArgument == '':
        return [stream, None, None]
    typeLeft, valueLeft, typeRight, valueRight = ParseCutArgument(cutArgument)
    if typeLeft is None:
        return [stream, None, None]
    if typeLeft == CUTTERM_NOTHING:
        positionBegin = 0
    elif typeLeft == CUTTERM_POSITION:
        positionBegin = valueLeft
    elif typeLeft == CUTTERM_FIND:
        positionBegin = Find(stream, valueLeft[0], valueLeft[1])
        if positionBegin == -1:
            return ['', None, None]
        positionBegin += valueLeft[2]
    else:
        raise Exception('Unknown value typeLeft')
    if typeRight == CUTTERM_NOTHING:
        positionEnd = len(stream)
    elif typeRight == CUTTERM_POSITION and valueRight < 0:
        positionEnd = len(stream) + valueRight
    elif typeRight == CUTTERM_POSITION:
        positionEnd = valueRight + 1
    elif typeRight == CUTTERM_LENGTH:
        positionEnd = positionBegin + valueRight
    elif typeRight == CUTTERM_FIND:
        positionEnd = Find(stream, valueRight[0], valueRight[1], positionBegin)
        if positionEnd == -1:
            return ['', None, None]
        else:
            positionEnd += len(valueRight[0])
        positionEnd += valueRight[2]
    else:
        raise Exception('Unknown value typeRight')
    return [stream[positionBegin:positionEnd], positionBegin, positionEnd]


# ── Output helpers ─────────────────────────────────────────────────────────────
def RemoveLeadingEmptyLines(data):
    if data[0] == '':
        return RemoveLeadingEmptyLines(data[1:])
    else:
        return data

def RemoveTrailingEmptyLines(data):
    if data[-1] == '':
        return RemoveTrailingEmptyLines(data[:-1])
    else:
        return data

def HeadTail(data, apply):
    count = 10
    if apply:
        lines = RemoveTrailingEmptyLines(RemoveLeadingEmptyLines(data.split('\n')))
        if len(lines) <= count * 2:
            return data
        else:
            return '\n'.join(lines[0:count] + ['...'] + lines[-count:])
    else:
        return data


# ── Extra info calculations ────────────────────────────────────────────────────
def ExtraInfoMD5(data):    return hashlib.md5(data).hexdigest()
def ExtraInfoSHA1(data):   return hashlib.sha1(data).hexdigest()
def ExtraInfoSHA256(data): return hashlib.sha256(data).hexdigest()

def CalculateByteStatistics(dPrevalence):
    sumValues = sum(dPrevalence.values())
    countNullByte = dPrevalence[0]
    countControlBytes = 0
    countWhitespaceBytes = 0
    for iter in range(1, 0x21):
        if chr(iter) in string.whitespace:
            countWhitespaceBytes += dPrevalence[iter]
        else:
            countControlBytes += dPrevalence[iter]
    countControlBytes += dPrevalence[0x7F]
    countPrintableBytes = sum(dPrevalence[i] for i in range(0x21, 0x7F))
    countHighBytes = sum(dPrevalence[i] for i in range(0x80, 0x100))
    entropy = 0.0
    for iter in range(0x100):
        if dPrevalence[iter] > 0:
            prevalence = float(dPrevalence[iter]) / float(sumValues)
            entropy += -prevalence * math.log(prevalence, 2)
    return sumValues, entropy, countNullByte, countControlBytes, countWhitespaceBytes, countPrintableBytes, countHighBytes

def ExtraInfoENTROPY(data):
    dPrevalence = {iter: 0 for iter in range(0x100)}
    for char in data:
        dPrevalence[P23Ord(char)] += 1
    _, entropy, *_ = CalculateByteStatistics(dPrevalence)
    return '%f' % entropy

def ExtraInfoHEADHEX(data):
    return '' if data is None else binascii.hexlify(data[:16]).decode()

def ExtraInfoHEADASCII(data):
    if data is None: return ''
    return ''.join([IFF(P23Ord(b) >= 32 and P23Ord(b) < 127, P23Chr(b), '.') for b in data[:16]])

def ExtraInfoTAILHEX(data):
    return '' if data is None else binascii.hexlify(data[-16:]).decode()

def ExtraInfoTAILASCII(data):
    if data is None: return ''
    return ''.join([IFF(P23Ord(b) >= 32 and P23Ord(b) < 127, P23Chr(b), '.') for b in data[-16:]])

def ExtraInfoHISTOGRAM(data):
    dPrevalence = {iter: 0 for iter in range(0x100)}
    for char in data:
        dPrevalence[P23Ord(char)] += 1
    result = []
    count = 0
    minimum = None
    maximum = None
    for iter in range(0x100):
        if dPrevalence[iter] > 0:
            result.append('0x%02x:%d' % (iter, dPrevalence[iter]))
            count += 1
            minimum = iter if minimum is None else min(minimum, iter)
            maximum = iter if maximum is None else max(maximum, iter)
    result.insert(0, '%d' % count)
    result.insert(1, IFF(minimum is None, '', '0x%02x' % minimum))
    result.insert(2, IFF(maximum is None, '', '0x%02x' % maximum))
    return ','.join(result)

def ExtraInfoBYTESTATS(data):
    dPrevalence = {iter: 0 for iter in range(0x100)}
    for char in data:
        dPrevalence[P23Ord(char)] += 1
    _, _, countNullByte, countControlBytes, countWhitespaceBytes, countPrintableBytes, countHighBytes = \
        CalculateByteStatistics(dPrevalence)
    return '%d,%d,%d,%d,%d' % (countNullByte, countControlBytes, countWhitespaceBytes,
                                countPrintableBytes, countHighBytes)

def FormatFiletime(filetime):
    if filetime == 0:
        return '0'
    FILETIME19700101 = 116444736000000000
    oDatetime = datetime.datetime.fromtimestamp(
        (filetime - FILETIME19700101) / 10000000, datetime.timezone.utc)
    return oDatetime.isoformat()

def GenerateExtraInfo(extra, index, indicator, moduleinfo, name, entry_metadata, stream):
    if extra == '':
        return ''
    if extra.startswith('!'):
        extra = extra[1:]
        prefix = ''
    else:
        prefix = ' '
    moduleinfo = moduleinfo.strip()
    if moduleinfo == '':
        moduleinfo = 'N/A'
    if KNOWN_CLSIDS == {}:
        clsidDesc = '<oletools missing>'
    else:
        clsidDesc = KNOWN_CLSIDS.get(entry_metadata[0].upper(), '')
    dExtras = {
        '%INDEX%':      lambda x: index,
        '%INDICATOR%':  lambda x: indicator,
        '%LENGTH%':     lambda x: '%d' % len(stream),
        '%NAME%':       lambda x: name,
        '%MD5%':        ExtraInfoMD5,
        '%SHA1%':       ExtraInfoSHA1,
        '%SHA256%':     ExtraInfoSHA256,
        '%ENTROPY%':    ExtraInfoENTROPY,
        '%HEADHEX%':    ExtraInfoHEADHEX,
        '%HEADASCII%':  ExtraInfoHEADASCII,
        '%TAILHEX%':    ExtraInfoTAILHEX,
        '%TAILASCII%':  ExtraInfoTAILASCII,
        '%HISTOGRAM%':  ExtraInfoHISTOGRAM,
        '%BYTESTATS%':  ExtraInfoBYTESTATS,
        '%CLSID%':      lambda x: entry_metadata[0],
        '%CLSIDDESC%':  lambda x: clsidDesc,
        '%MODULEINFO%': lambda x: moduleinfo,
        '%CTIME%':      lambda x: FormatFiletime(entry_metadata[1]),
        '%MTIME%':      lambda x: FormatFiletime(entry_metadata[2]),
        '%CTIMEHEX%':   lambda x: '%016x' % entry_metadata[1],
        '%MTIMEHEX%':   lambda x: '%016x' % entry_metadata[2],
    }
    for variable in dExtras:
        if variable in extra:
            extra = extra.replace(variable, dExtras[variable](stream))
    return prefix + extra.replace(r'\t', '\t').replace(r'\n', '\n')


# ── OLE helpers ────────────────────────────────────────────────────────────────
def OLE10HeaderPresent(data):
    length = len(data)
    if length < 6:
        return False
    size, data = ReadDWORD(data)
    if size is None:
        return False
    if size + 4 != length:
        return False
    version, data = ReadWORD(data)
    return version == 2

def GetUnusedData(ole, fname):
    sid = ole._find(fname)
    entry = ole.direntries[sid]
    if entry.size < ole.minisectorcutoff:
        increase = ole.minisectorsize
    else:
        increase = ole.sectorsize
    currentsize = entry.size
    lendata = currentsize
    while True:
        currentsize += increase
        data = ole._open(entry.isectStart, currentsize).read()
        if len(data) == lendata:
            return data[entry.size:]
        else:
            lendata = len(data)

def OLEGetStreams(ole, storages, unuseddata):
    olestreams = []
    if storages:
        olestreams.append([0, [ole.root.name], ole.root.entry_type,
                           [ole.root.clsid, ole.root.createTime, ole.root.modifyTime], '', 0])
    for fname in ole.listdir(storages=storages):
        unusedData = b''
        if ole.get_type(fname) == 1:
            data = b''
        else:
            data = ole.openstream(fname).read()
            if unuseddata:
                unusedData = GetUnusedData(ole, fname)
        direntry = ole.direntries[ole._find(fname)]
        olestreams.append([0, fname, ole.get_type(fname),
                           [ole.getclsid(fname), direntry.createTime, direntry.modifyTime],
                           data + unusedData, len(unusedData)])
    for sid in range(len(ole.direntries)):
        entry = ole.direntries[sid]
        if entry is None:
            entry = ole._load_direntry(sid)
            if entry.entry_type == 2:
                olestreams.append([1, entry.name, entry.entry_type, ['', 0, 0],
                                   ole._open(entry.isectStart, entry.size).read(), 0])
    return olestreams

def SelectPart(stream, part, moduleinfodata):
    if part == '':
        return stream
    if part not in ['c', 's']:
        return ''
    if moduleinfodata is None:
        return ''
    if part == 'c':
        return stream[:moduleinfodata[6]]
    else:
        return stream[moduleinfodata[6]:]

def ParseVBADIR(ole):
    vbadirinfo = []
    for fname in ole.listdir():
        if len(fname) >= 2 and fname[-2] == 'VBA' and fname[-1] == 'dir':
            vbadirinfo = [fname]
            status, vbadirdata = Decompress(ole.openstream(fname).read(), False)
            if status:
                for position in FindAll(vbadirdata, '\x0F\x00\x02\x00\x00\x00'):
                    result = struct.unpack('<HIHHIHH', C2BIP3(vbadirdata[position:][0:18]))
                    if result[3] == 0x13 and result[4] == 0x02 and result[6] == 0x19:
                        vbadirinfo.append(result[2])
                        moduledata = vbadirdata[position + 16:]
                        moduleinfo = {}
                        while len(moduledata) > 2 and moduledata[0:2] == '\x19\x00':
                            result = struct.unpack('<HI', C2BIP3(moduledata[0:6]))
                            moduledata = moduledata[6:]
                            namerecord = moduledata[0:result[1]]
                            moduledata = moduledata[result[1]:]
                            result = struct.unpack('<HI', C2BIP3(moduledata[0:6]))
                            if result[0] != 0x47:
                                break
                            moduledata = moduledata[6:]
                            nameunicoderecord = moduledata[0:result[1]]
                            moduledata = moduledata[result[1]:]
                            result = struct.unpack('<HI', C2BIP3(moduledata[0:6]))
                            if result[0] != 0x1A:
                                break
                            moduledata = moduledata[6:]
                            streamnamerecord = moduledata[0:result[1]]
                            moduledata = moduledata[result[1]:]
                            result = struct.unpack('<HI', C2BIP3(moduledata[0:6]))
                            if result[0] != 0x32:
                                break
                            moduledata = moduledata[6:]
                            streamnameunicoderecord = moduledata[0:result[1]]
                            moduledata = moduledata[result[1]:]
                            result = struct.unpack('<HI', C2BIP3(moduledata[0:6]))
                            if result[0] != 0x1C:
                                break
                            moduledata = moduledata[6:]
                            docstringrecordrecord = moduledata[0:result[1]]
                            moduledata = moduledata[result[1]:]
                            result = struct.unpack('<HI', C2BIP3(moduledata[0:6]))
                            if result[0] != 0x48:
                                break
                            moduledata = moduledata[6:]
                            docstringunicoderecordrecord = moduledata[0:result[1]]
                            moduledata = moduledata[result[1]:]
                            result = struct.unpack('<HII', C2BIP3(moduledata[0:10]))
                            if result[0] != 0x31 or result[1] != 0x04:
                                break
                            moduledata = moduledata[10:]
                            moduleoffset = result[2]
                            moduledata = moduledata[10 + 8 + 6:]
                            if moduledata[0:2] != '\x2B\x00':
                                moduledata = moduledata[6:]
                            if moduledata[0:2] != '\x2B\x00':
                                moduledata = moduledata[6:]
                            moduledata = moduledata[2 + 4:]
                            moduleinfo[streamnameunicoderecord] = [
                                namerecord, nameunicoderecord, streamnamerecord,
                                streamnameunicoderecord, docstringrecordrecord,
                                docstringunicoderecordrecord, moduleoffset]
                        if moduleinfo != {}:
                            vbadirinfo.append(moduleinfo)
    return vbadirinfo

def PrintUserdefinedProperties(ole, streamname):
    if 'get_userdefined_properties' not in dir(ole):
        return
    userdefinedproperties = ole.get_userdefined_properties(streamname)
    if len(userdefinedproperties) > 0:
        print('User defined properties:')
        for prop in userdefinedproperties:
            print(' %s: %s' % (prop['property_name'], prop['value']))

class cMyJSONOutput():
    def __init__(self):
        self.items = []
        self.counter = 1

    def AddIdItem(self, id, name, data):
        self.items.append({'id': id, 'name': name,
                           'content': binascii.b2a_base64(data).strip(b'\n').decode()})

    def AddItem(self, name, data):
        self.AddIdItem(self.counter, name, data)
        self.counter += 1

    def GetJSON(self):
        return json.dumps({'version': 2, 'id': 'didierstevens.com', 'type': 'content',
                           'fields': ['id', 'name', 'content'], 'items': self.items})


# ── YARA ───────────────────────────────────────────────────────────────────────
def YARACompile(ruledata):
    if ruledata.startswith('#'):
        if ruledata.startswith('#h#'):
            rule = binascii.a2b_hex(ruledata[3:]).decode('latin')
        elif ruledata.startswith('#b#'):
            rule = binascii.a2b_base64(ruledata[3:]).decode('latin')
        elif ruledata.startswith('#s#'):
            rule = 'rule string {strings: $a = "%s" ascii wide nocase condition: $a}' % ruledata[3:]
        elif ruledata.startswith('#q#'):
            rule = ruledata[3:].replace("'", '"')
        elif ruledata.startswith('#x#'):
            rule = 'rule hexadecimal {strings: $a = { %s } condition: $a}' % ruledata[3:]
        elif ruledata.startswith('#r#'):
            rule = 'rule regex {strings: $a = /%s/ ascii wide nocase condition: $a}' % ruledata[3:]
        else:
            rule = ruledata[1:]
        return yara.compile(source=rule, externals={'streamname': '', 'VBA': False}), rule
    else:
        # [SECURITY] Directory walk removed — only single-file YARA rules accepted
        dFilepaths = {}
        for filename in ProcessAt(ruledata):
            if os.path.isfile(filename):
                dFilepaths[filename] = filename
            else:
                print('Warning: YARA rule file not found: %s' % filename)
        return yara.compile(filepaths=dFilepaths, externals={'streamname': '', 'VBA': False}), \
               ','.join(dFilepaths.values())


# ── Hash helpers ───────────────────────────────────────────────────────────────
class cHashCRC32():
    def __init__(self):
        self.crc32 = None

    def update(self, data):
        self.crc32 = zlib.crc32(data)

    def hexdigest(self):
        return '%08x' % (self.crc32 & 0xffffffff)

class cHashChecksum8():
    def __init__(self):
        self.sum = 0

    def update(self, data):
        if sys.version_info[0] >= 3:
            self.sum += sum(data)
        else:
            self.sum += sum(map(ord, data))

    def hexdigest(self):
        return '%08x' % self.sum

dSpecialHashes = {'crc32': cHashCRC32, 'checksum8': cHashChecksum8}

def GetHashObjects(algorithms):
    dHashes = {}
    if algorithms == '':
        algorithms = os.getenv('DSS_DEFAULT_HASH_ALGORITHMS', 'md5')
    hashes = algorithms.split(',') if ',' in algorithms else algorithms.split(';')
    for name in hashes:
        if name not in dSpecialHashes and name not in hashlib.algorithms_available:
            print('Error: unknown hash algorithm: %s' % name)
            return [], {}
        elif name in dSpecialHashes:
            dHashes[name] = dSpecialHashes[name]()
        else:
            dHashes[name] = hashlib.new(name)
    return hashes, dHashes

def CalculateChosenHash(data):
    hashes, dHashes = GetHashObjects('')
    dHashes[hashes[0]].update(data)
    return dHashes[hashes[0]].hexdigest(), hashes[0]

def PrintWarningSelection(select, selectionCounter):
    if select != '' and selectionCounter == 0:
        print('Warning: no stream was selected with expression %s' % select)

def CreateZipFileObject(arg1, arg2):
    if 'AESZipFile' in dir(zipfile):
        return zipfile.AESZipFile(arg1, arg2)
    else:
        return zipfile.ZipFile(arg1, arg2)


# ── Core OLE analysis ──────────────────────────────────────────────────────────
def OLESub(ole, data, prefix, rules, options):
    returnCode = 1
    selectionCounter = 0

    if options.metadata:
        metadata = ole.get_metadata()
        print('Properties SummaryInformation:')
        for attribute in metadata.SUMMARY_ATTRIBS:
            value = getattr(metadata, attribute)
            if value is not None:
                if attribute == 'codepage':
                    print(' %s: %s %s' % (attribute, value, LookupCodepage(value)))
                else:
                    print(' %s: %s' % (attribute, value))
        PrintUserdefinedProperties(ole, ['\x05SummaryInformation'])
        print('Properties DocumentSummaryInformation:')
        for attribute in metadata.DOCSUM_ATTRIBS:
            value = getattr(metadata, attribute)
            if value is not None:
                if attribute == 'codepage_doc':
                    print(' %s: %s %s' % (attribute, value, LookupCodepage(value)))
                else:
                    print(' %s: %s' % (attribute, value))
        PrintUserdefinedProperties(ole, ['\x05DocumentSummaryInformation'])
        return (returnCode, 0)

    if options.jsonoutput:
        oMyJSONOutput = cMyJSONOutput()
        if options.vbadecompress:
            counter = 1
            for orphan, fname, entry_type, entry_metadata, stream, sizeUnusedData in \
                    OLEGetStreams(ole, options.storages, options.unuseddata):
                vbacode = SearchAndDecompress(stream, '')
                if vbacode != '':
                    oMyJSONOutput.AddIdItem(counter, PrintableName(fname), vbacode.encode())
                counter += 1
        else:
            for orphan, fname, entry_type, entry_metadata, stream, sizeUnusedData in \
                    OLEGetStreams(ole, options.storages, options.unuseddata):
                oMyJSONOutput.AddItem(PrintableName(fname), stream)
        print(oMyJSONOutput.GetJSON())
        return (returnCode, 0)

    vbadirinfo = ParseVBADIR(ole)
    dModuleinfo = vbadirinfo[2] if len(vbadirinfo) == 3 else {}

    if options.select == '':
        counter = 1
        vbaConcatenate = ''

        for orphan, fname, entry_type, entry_metadata, stream, sizeUnusedData in \
                OLEGetStreams(ole, options.storages, options.unuseddata):
            indicator = ' '
            macroPresent = False
            moduleinfo = ' ' * 12 if options.info else ''
            if options.unuseddata:
                lengthString = '            '
            else:
                lengthString = '       '

            if entry_type == 5:
                indicator = 'R'
            elif entry_type == 1:
                indicator = '.'
            elif entry_type == 2:
                if options.unuseddata:
                    lengthString = '%12s' % ('%d(%d)' % (len(stream), sizeUnusedData))
                else:
                    lengthString = '%7d' % len(stream)
                moduleinfodata = dModuleinfo.get(
                    ''.join([c + '\x00' for c in fname[-1]]), None)
                if options.info and moduleinfodata is not None:
                    moduleinfo = '%12s' % ('%d+%d' % (moduleinfodata[6],
                                                       len(stream) - moduleinfodata[6]))
                macroPresent = FindCompression(stream) != -1
                if macroPresent:
                    returnCode = 2
                    if not SearchAndDecompressSub(stream)[0]:
                        indicator = 'E'
                    else:
                        indicator = 'M'
                        if MacrosContainsOnlyAttributesOrOptions(stream):
                            indicator = 'm'
                elif not macroPresent and moduleinfodata is not None:
                    indicator = '!'
                elif OLE10HeaderPresent(stream):
                    indicator = 'O'

            index = '%s%d' % (prefix, counter)
            if not options.quiet:
                line = '%3s: %s %s%s %s' % (index, indicator, lengthString,
                                              moduleinfo, PrintableName(fname, orphan))
                if indicator.lower() == 'm' and options.vbadecompress:
                    streamForExtra = SearchAndDecompress(stream).encode()
                else:
                    streamForExtra = stream
                if options.calc:
                    line += ' %s' % hashlib.md5(streamForExtra).hexdigest()
                if options.extra.startswith('!'):
                    line = ''
                line += GenerateExtraInfo(options.extra, index, indicator, moduleinfo,
                                          PrintableName(fname, orphan), entry_metadata, streamForExtra)
                print(line)

            counter += 1

            if options.yara is not None:
                oDecoders = [cIdentity(stream, None)]
                for oDecoder in oDecoders:
                    while oDecoder.Available():
                        for result in rules.match(
                                data=oDecoder.Decode(),
                                externals={'streamname': PrintableName(fname), 'VBA': False}):
                            print('               YARA rule%s: %s' % (
                                IFF(oDecoder.Name() == '', '',
                                    ' (stream decoder: %s)' % oDecoder.Name()),
                                result.rule))
                            if options.yarastrings:
                                for oStringMatch in result.strings:
                                    for oStringMatchInstance in oStringMatch.instances:
                                        print('               %06x %02x %s:' % (
                                            oStringMatchInstance.offset,
                                            oStringMatchInstance.xor_key,
                                            oStringMatch.identifier))
                                        print('                %s' % binascii.hexlify(
                                            oStringMatchInstance.plaintext()).decode())
                                        print('                %s' % repr(
                                            oStringMatchInstance.plaintext()))

            if indicator.lower() == 'm':
                vbaConcatenate += SearchAndDecompress(stream) + '\n'

        if options.yara is not None and vbaConcatenate != '':
            print('All VBA source code:')
            for result in rules.match(data=vbaConcatenate,
                                       externals={'streamname': '', 'VBA': True}):
                print('               YARA rule: %s' % result.rule)
                if options.yarastrings:
                    for oStringMatch in result.strings:
                        for oStringMatchInstance in oStringMatch.instances:
                            print('               %06x %02x %s:' % (
                                oStringMatchInstance.offset,
                                oStringMatchInstance.xor_key,
                                oStringMatch.identifier))
                            print('                %s' % binascii.hexlify(
                                oStringMatchInstance.plaintext()).decode())
                            print('                %s' % repr(oStringMatchInstance.plaintext()))

    else:
        if options.decompress:
            DecompressFunction = HeuristicDecompress
        else:
            DecompressFunction = lambda x: x
        if options.dump:
            DumpFunction = lambda x: x
            IfWIN32SetBinary(sys.stdout)
        elif options.hexdump:
            DumpFunction = HexDump
        elif options.vbadecompress:
            if options.select == 'a':
                DumpFunction = lambda x: SearchAndDecompress(x, '')
            else:
                DumpFunction = SearchAndDecompress
        elif options.vbadecompressskipattributes:
            if options.select == 'a':
                DumpFunction = lambda x: SearchAndDecompress(x, '', True)
            else:
                DumpFunction = lambda x: SearchAndDecompress(x, skipAttributes=True)
        elif options.vbadecompresscorrupt:
            DumpFunction = lambda x: SearchAndDecompress(x, None)
        elif options.extract:
            DumpFunction = Extract
            IfWIN32SetBinary(sys.stdout)
        elif options.info:
            DumpFunction = Info
        elif options.translate != '':
            DumpFunction = Translate(options.translate)
        elif options.strings:
            DumpFunction = DumpFunctionStrings
        elif options.asciidumprle:
            DumpFunction = lambda x: HexAsciiDump(x, True)
        else:
            DumpFunction = HexAsciiDump

        counter = 1
        if options.select.endswith('c') or options.select.endswith('s'):
            selection = options.select[:-1]
            part = options.select[-1]
        else:
            selection = options.select
            part = ''

        for orphan, fname, entry_type, entry_metadata, stream, sizeUnusedData in \
                OLEGetStreams(ole, options.storages, options.unuseddata):
            if (selection == 'a' or
                    ('%s%d' % (prefix, counter)) == selection.upper() or
                    (prefix == 'A' and str(counter) == selection) or
                    PrintableName(fname).lower() == selection.lower()):
                output = DumpFunction(
                    DecompressFunction(
                        DecodeFunction(
                            decoders, options,
                            CutData(SelectPart(stream, part,
                                               dModuleinfo.get(
                                                   ''.join([c + '\x00' for c in fname[-1]]),
                                                   None)),
                                    options.cut)[0])))
                if options.trimnull and type(output) == str:
                    pos = output.find('\x00')
                    if pos != -1:
                        output = output[:pos]
                StdoutWriteChunked(HeadTail(output, options.headtail))
                selectionCounter += 1
                if selection != 'a':
                    break
            counter += 1

    return (returnCode, selectionCounter)


def OLEDump(filename, options):
    returnCode = 0

    if filename != '' and not os.path.isfile(filename):
        print('Error: %s is not a file.' % filename)
        return returnCode

    rules = None
    if options.yara is not None:
        if 'yara' not in sys.modules:
            print('Error: option yara requires the YARA Python module.')
            return returnCode
        rules, rulesVerbose = YARACompile(options.yara)
        if options.verbose:
            print(rulesVerbose)

    if filename == '':
        IfWIN32SetBinary(sys.stdin)
        if sys.version_info[0] > 2:
            oStringIO = DataIO(sys.stdin.buffer.read())
        else:
            oStringIO = DataIO(sys.stdin.read())
    elif filename.lower().endswith('.zip'):
        oZipfile = CreateZipFileObject(filename, 'r')
        try:
            # [SECURITY] MALWARE_PASSWORD used directly — no options.password
            oZipContent = oZipfile.open(oZipfile.infolist()[0], 'r', C2BIP3(MALWARE_PASSWORD))
        except NotImplementedError:
            print('This ZIP file is possibly not readable with module zipfile.\n'
                  'Try installing module pyzipper: pip install pyzipper')
            return returnCode
        oStringIO = DataIO(oZipContent.read())
        oZipContent.close()
        oZipfile.close()
    else:
        oStringIO = DataIO(open(filename, 'rb').read())

    if options.find != '':
        filecontent = oStringIO.read()
        locations = FindAll(filecontent, OLEFILE_MAGIC)
        if len(locations) == 0:
            print('No embedded OLE files found')
        else:
            if options.find == 'l':
                print('Position of potential embedded OLE files:')
                for index, position in enumerate(locations):
                    print(' %d 0x%08x' % (index + 1, position))
            else:
                index = int(options.find)
                if index <= 0 or index > len(locations):
                    print('Wrong index, must be between 1 and %d' % len(locations))
                else:
                    ole = olefile.OleFileIO(DataIO(filecontent[locations[int(options.find) - 1]:]))
                    returnCode, selectionCounter = OLESub(ole, b'', '', rules, options)
                    PrintWarningSelection(options.select, selectionCounter)
                    ole.close()
        return returnCode

    magic = oStringIO.read(6)
    oStringIO.seek(0)

    if magic[0:4] == OLEFILE_MAGIC:
        ole = olefile.OleFileIO(oStringIO)
        oStringIO.seek(0)
        returnCode, selectionCounter = OLESub(ole, oStringIO.read(), '', rules, options)
        PrintWarningSelection(options.select, selectionCounter)
        ole.close()

    elif magic[0:2] == b'PK':
        oZipfile = CreateZipFileObject(oStringIO, 'r')
        counter = 0
        selectionCounterTotal = 0
        oleFileFound = False
        OPCFound = False
        for info in oZipfile.infolist():
            oZipContent = oZipfile.open(info, 'r')
            content = oZipContent.read()
            if info.filename == '[Content_Types].xml':
                OPCFound = True
            if content[0:4] == OLEFILE_MAGIC:
                letter = chr(P23Ord('A') + counter)
                counter += 1
                if options.select == '':
                    if not options.quiet and not options.jsonoutput:
                        print('%s: %s' % (letter, info.filename))
                ole = olefile.OleFileIO(DataIO(content))
                returnCodeSub, selectionCounter = OLESub(ole, content, letter, rules, options)
                returnCode = max(returnCode, returnCodeSub)
                selectionCounterTotal += selectionCounter
                oleFileFound = True
                ole.close()
            oZipContent.close()
        if not oleFileFound:
            print('Warning: no OLE file was found inside this ZIP container%s' %
                  IFF(OPCFound, ' (OPC)', ''))
        PrintWarningSelection(options.select, selectionCounterTotal)
        oZipfile.close()

    else:
        data = oStringIO.read()
        oStringIO.seek(0)
        if (b'<?xml' in data and
                b"<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>" not in data):
            try:
                oXML = xml.dom.minidom.parse(oStringIO)
            except Exception:
                print('Error: parsing %s as XML.' % filename)
                return -1
            counter = 0
            for oElement in oXML.getElementsByTagName('*'):
                if oElement.firstChild and oElement.firstChild.nodeValue:
                    try:
                        xmldata = binascii.a2b_base64(oElement.firstChild.nodeValue)
                    except (binascii.Error, UnicodeEncodeError, ValueError):
                        xmldata = ''
                    content = C2BIP3(xmldata)
                    if content.startswith(ACTIVEMIME_MAGIC):
                        content = HeuristicZlibDecompress(content)
                    if content[0:4] == OLEFILE_MAGIC:
                        letter = chr(P23Ord('A') + counter)
                        counter += 1
                        if options.select == '':
                            if not options.quiet:
                                nameValue = ''
                                for key, value in oElement.attributes.items():
                                    if key.endswith(':name'):
                                        nameValue = value
                                        break
                                print('%s: %s' % (letter, nameValue))
                        ole = olefile.OleFileIO(DataIO(content))
                        returnCodeSub, selectionCounter = OLESub(ole, content, letter, rules, options)
                        returnCode = max(returnCode, returnCodeSub)
                        PrintWarningSelection(options.select, selectionCounter)
                        ole.close()
        elif data.startswith(ACTIVEMIME_MAGIC):
            content = HeuristicZlibDecompress(data)
            if content[0:4] == OLEFILE_MAGIC:
                ole = olefile.OleFileIO(DataIO(content))
                returnCode, selectionCounter = OLESub(ole, content, '', rules, options)
                PrintWarningSelection(options.select, selectionCounter)
                ole.close()
        else:
            print('Error: %s is not a valid OLE file.' % filename)

    return returnCode

def OptionsEnvironmentVariables(options):
    if options.extra == '':
        options.extra = os.getenv('OLEDUMP_EXTRA', options.extra)

def Main():
    oParser = optparse.OptionParser(
        usage='usage: %prog [options] [file]\nAnalyze OLE files (Compound Binary Files)',
        version='%prog 0.0.85-secure')
    oParser.add_option('-m', '--man',    action='store_true', default=False, help='Print manual')
    oParser.add_option('-s', '--select', default='',          help='Select stream index for dumping (a for all)')
    oParser.add_option('-d', '--dump',   action='store_true', default=False, help='Raw dump')
    oParser.add_option('-x', '--hexdump',      action='store_true', default=False, help='Hex dump')
    oParser.add_option('-a', '--asciidump',    action='store_true', default=False, help='ASCII dump')
    oParser.add_option('-A', '--asciidumprle', action='store_true', default=False, help='ASCII dump with RLE')
    oParser.add_option('-S', '--strings',      action='store_true', default=False, help='Strings dump')
    oParser.add_option('-T', '--headtail',     action='store_true', default=False, help='Head & tail output')
    oParser.add_option('-v', '--vbadecompress',              action='store_true', default=False, help='VBA decompression')
    oParser.add_option('--vbadecompressskipattributes',      action='store_true', default=False, help='VBA decompression, skip attributes')
    oParser.add_option('--vbadecompresscorrupt',             action='store_true', default=False, help='VBA decompression, show partial if corrupt')
    oParser.add_option('-r', '--raw',    action='store_true', default=False, help='Read raw file')
    oParser.add_option('-t', '--translate', type=str, default='', help='String translation codec')
    oParser.add_option('-e', '--extract',   action='store_true', default=False, help='Extract OLE embedded file')
    oParser.add_option('-i', '--info',      action='store_true', default=False, help='Print extra info')
    oParser.add_option('-q', '--quiet',     action='store_true', default=False, help='Only print plugin output')
    oParser.add_option('-y', '--yara',      help='YARA rule file or #rule to check streams')
    oParser.add_option('--yarastrings',     action='store_true', default=False, help='Print YARA strings')
    oParser.add_option('-M', '--metadata',  action='store_true', default=False, help='Print metadata')
    oParser.add_option('-c', '--calc',      action='store_true', default=False, help='Add hash to output')
    oParser.add_option('--decompress',      action='store_true', default=False, help='Search for and decompress compressed data')
    oParser.add_option('-V', '--verbose',   action='store_true', default=False, help='Verbose output')
    oParser.add_option('-C', '--cut',    type=str, default='', help='Cut data')
    oParser.add_option('-E', '--extra',  type=str, default='', help='Extra info (env: OLEDUMP_EXTRA)')
    oParser.add_option('--storages',        action='store_true', default=False, help='Include storages')
    oParser.add_option('-f', '--find',   type=str, default='', help='Find embedded OLE files')
    oParser.add_option('-j', '--jsonoutput', action='store_true', default=False, help='JSON output')
    oParser.add_option('-u', '--unuseddata', action='store_true', default=False, help='Include unused data after stream')
    oParser.add_option('--trimnull',         action='store_true', default=False, help='Trim at first null byte')

    (options, args) = oParser.parse_args()

    if options.man:
        oParser.print_help()
        return 0

    if ParseCutArgument(options.cut)[0] is None:
        print('Error: the cut option expression is invalid: %s' % options.cut)
        return 0

    OptionsEnvironmentVariables(options)

    if len(args) > 1:
        oParser.print_help()
        return 0
    elif len(args) == 0:
        return OLEDump('', options)
    else:
        return OLEDump(args[0], options)


if __name__ == '__main__':
    sys.exit(Main())
