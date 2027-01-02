package internetdata

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// written is whether every server reads a path as it stands: nothing in it is encoded still, looks like another character, or
// ends a path or a part of one, as the semicolon in /admin;x.css does to Tomcat.
func written(path string) bool {
	return settled(path) && !strings.ContainsAny(path, ";?#")
}

// The patterns below read a path with each byte as a character of its own, as latin1 gives it.

// dots is a step up or in place, with either slash, with the semicolon a Java server ends a part of a path at, and with
// the marks a path itself ends at. A NUL stands here for any control character, space, DEL or stray byte: nothing to one
// server and the end of the path to another, so any number may stand between two characters and after the last. After a lone
// dot it is no end, since ". Notes.txt" steps nowhere.
// A name that ends in two dots counts too: a server that puts a folder in place of /assets reads /assets../admin as a step up.
var dots = regexp.MustCompile(`(?:^|[/\\])\x00*\.\x00*(?:\.\x00*(?:[/\\;?#\x00]|$)|[/\\;?#]|$)|` +
	`[^./\\\x00]\x00*\.\x00*\.\x00*(?:[/\\;?#]|$)`)

// A server can also end the path at a NUL, behind the two dots that end a name: /assets/img..%00x. blank marks a space with
// the same byte, and /assets/hm..%20a.txt leads nowhere, so dots ahead of one count only in a path that holds a NUL too, in
// whichever round each of them shows.
var nameEnded = regexp.MustCompile(`[^./\\\x00]\x00*\.\x00*\.\x00`)

const laterByte = `(?:\x{80}|%(?:25)*80)`

// Half of a character past U+FFFF, %ude00, is no NUL, though its last byte is zero.
var escapedNul = regexp.MustCompile(`(?i)%(?:25)*(?:00|u(?:[0-9abcef][0-9a-f]|d[0-7])00)|(?:\x{c0}|%(?:25)*c0)` + laterByte +
	`|(?:\x{e0}|%(?:25)*e0)` + laterByte + `{2}|(?:\x{f0}|%(?:25)*f0)` + laterByte + `{3}|(?:\x{f8}|%(?:25)*f8)` + laterByte +
	`{4}|(?:\x{fc}|%(?:25)*fc)` + laterByte + `{5}`)

var escape = regexp.MustCompile(`(?i)%\x00*([0-9a-f])\x00*([0-9a-f])`)

// stepUp is a step up alone, for a text read more loosely: \xc9./x with its stray byte out is no step in place, nor is
// 50%if./b, where %if is a slash to a decoder that counts on past F.
var stepUp = regexp.MustCompile(`(?:^|[/\\])\x00*\.\x00*\.\x00*(?:[/\\;?#\x00]|$)|` +
	`[^./\\\x00]\x00*\.\x00*\.\x00*(?:[/\\;?#]|$)`)

// wideEscapes are %u002e, several together, since a character past U+FFFF is written as two.
var wideEscapes = regexp.MustCompile(`(?i)(?:%\x00*u(?:\x00*[0-9a-f]){4})+`)

// looseEscape is %c0%qf, as an old decoder reads it that counts on past F.
var looseEscape = regexp.MustCompile(`(?i)%\x00*([0-9a-z])\x00*([0-9a-z])`)

// letter is a character of UTF-8 past ASCII, with an N between its bytes.
const letter = `[\x{c2}-\x{df}]N[\x{80}-\x{bf}]|\x{e0}N[\x{a0}-\x{bf}]N[\x{80}-\x{bf}]|\x{ed}N[\x{80}-\x{9f}]N[\x{80}-\x{bf}]|` +
	`[\x{e1}-\x{ec}\x{ee}\x{ef}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]|\x{f0}N[\x{90}-\x{bf}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]|` +
	`[\x{f1}-\x{f3}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]|\x{f4}N[\x{80}-\x{8f}]N[\x{80}-\x{bf}]N[\x{80}-\x{bf}]`

// letters are those characters, in bytes that a NUL can stand between.
var letters = regexp.MustCompile(strings.ReplaceAll(letter, "N", `\x00*`))

// strays are those characters written whole, and each byte that is part of none.
var strays = regexp.MustCompile(strings.ReplaceAll(letter, "N", "") + `|[\x{80}-\x{ff}]`)

// What a stray byte is marked as, by its kind: a first byte of a character, a later one, half of a character past U+FFFF,
// a four-byte lead above the Unicode limit, a retired five- or six-byte lead, or a byte that never started a character.
const (
	firstMark   = "\u0100"
	laterMark   = "\u0101"
	halfMark    = "\u0102"
	oldMark     = "\u0103"
	wasteMark   = "\u0104"
	tooHighMark = "\u0105"
)

// cutStep is a step up with a stray byte behind it, which a server may read the path no further than. The kinds are told
// apart since .\x80.\xe9 may lose the one between its dots and end at the other.
var cutStep = regexp.MustCompile(`(^|[/\\])([\x00\x{100}-\x{105}]*)\.([\x00\x{100}-\x{105}]*)\.\x00*([\x{100}-\x{105}])`)

var marks = strings.NewReplacer(firstMark, "", laterMark, "", halfMark, "", oldMark, "", wasteMark, "", tooHighMark, "")

// overlong is ASCII in more bytes of UTF-8 than it takes, %c0%ae, as a server reads it that checks neither the length nor
// that the later bytes are later bytes: %e0%40%ae is a dot too.
var overlong = overlongTo(`\x00*[\x00@\x{80}\x{c0}]`, `\x00*([\x00\x01@A\x{80}\x{81}\x{c0}\x{c1}])`, `[^\x00\x{102}]`)

// Some decoders check only the final byte.
var overlongLast = overlongTo(`\x00*[\x00@\x{80}\x{c0}]`, `\x00*([\x00\x01@A\x{80}\x{81}\x{c0}\x{c1}])`, `[\x{80}-\x{bf}]`)

// overlongAlone is that where every later byte is checked, so a stray %c0 or %e0%41 behind two dots is left for a server
// to end at.
var overlongAlone = overlongTo(`\x00*\x{80}`, `\x00*([\x{80}\x{81}])`, `[\x{80}-\x{bf}]`)

func overlongTo(none, high, last string) *regexp.Regexp {
	return regexp.MustCompile(strings.NewReplacer("NONE", none, "HIGH", high).Replace(
		`(?:([\x{c0}\x{c1}])|\x{e0}HIGH|\x{f0}NONEHIGH|\x{f8}NONENONEHIGH|\x{fc}NONENONENONEHIGH)[\x00\x{102}]*(` + last + `)`))
}

var blanks = regexp.MustCompile(`[\x00- \x7f]`)

var manyBlanks = regexp.MustCompile(`\x00{7,}`)

const sixBlanks = "\x00\x00\x00\x00\x00\x00"

// loneLeads are first bytes of a character with another's behind them, which a server may drop: %c0%c0%ae is a dot too.
var loneLeads = regexp.MustCompile(`(?:[\x{c0}-\x{ff}]\x00*)+([\x{c0}-\x{ff}])`)

// unused are the bytes that UTF-8 never had a use for, which one may drop too: %c0%ff%ae.
var unused = regexp.MustCompile(`[\x{f5}-\x{f7}\x{fe}\x{ff}]`)

// retired are those and the ones of its five and six byte forms, which it has no use for any more.
var retired = regexp.MustCompile(`[\x{f5}-\x{ff}]`)

// ordinary is a path with nothing to decode or to fold.
var ordinary = regexp.MustCompile(`^[!-$&-~]*$`)

const (
	rounds = 6
	// The longest path that is read, in bytes, unless it is plain ASCII with nothing to decode.
	longest = 4096
	// The most of a path's readings that is gone through together, in bytes.
	work = 32768
)

// reading is a text as some server reads it, and the pattern of a step out in it.
type reading struct {
	text string
	step *regexp.Regexp
}

// evasive is whether a server can read a path as leading elsewhere: /webhooks/..%2Fadmin is /admin to many, and so is
// /webhooks/%252e%252e/admin where an app behind another proxy decodes it once more. A path with escapes that is too long or
// too tangled to read through counts as one that leads elsewhere.
func evasive(url *url.URL) bool {
	if strings.Contains(url.Path, "\\") || strings.Contains(strings.ToLower(url.EscapedPath()), "%2f") {
		return true
	}
	if ordinary.MatchString(url.Path) {
		return dots.MatchString(url.Path)
	}
	if len(url.Path) > longest {
		return true
	}
	if settled(url.Path) {
		return dots.MatchString(url.Path)
	}
	texts := []reading{{latin1(url.Path), dots}}
	hasNul, endsThere := strings.Contains(url.Path, "\x00"), false
	seen := map[string]bool{}
	done := 0
	for round := 0; round < rounds; round++ {
		next := []reading{}
		for _, from := range texts {
			text := manyBlanks.ReplaceAllString(from.text, sixBlanks)
			reads := readingsOf(text, from.step, work-done)
			for _, read := range reads {
				done += len(read.text)
			}
			if done > work {
				return true
			}
			for _, read := range reads {
				hasNul = hasNul || escapedNul.MatchString(read.text)
				endsThere = endsThere || nameEnded.MatchString(read.text)
				if read.step.MatchString(read.text) || (hasNul && endsThere) {
					return true
				}
				// Without a percent sign, no later round reads it any other way.
				if !strings.Contains(read.text, "%") {
					continue
				}
				for _, then := range []struct {
					digits *regexp.Regexp
					step   *regexp.Regexp
				}{{escape, read.step}, {looseEscape, stepUp}} {
					decoded := then.digits.ReplaceAllStringFunc(read.text, func(found string) string {
						written := strings.ReplaceAll(found[1:], "\x00", "")
						high, _ := strconv.ParseUint(written[:1], 36, 8)
						low, _ := strconv.ParseUint(written[1:], 36, 8)
						return asBytes([]uint16{uint16(high*16 + low)})
					})
					strict := then.step == dots
					if decoded == text || seen["1"+decoded] || (!strict && seen["2"+decoded]) {
						continue
					}
					if strict {
						seen["1"+decoded] = true
					} else {
						seen["2"+decoded] = true
					}
					next = append(next, reading{decoded, then.step})
				}
			}
		}
		if len(next) == 0 {
			return false
		}
		texts = next
	}
	return true
}

// settled is whether a path holds nothing to decode or to fold, which a name in any alphabet can say.
func settled(path string) bool {
	if !utf8.ValidString(path) || strings.Contains(path, "%") || blanks.MatchString(path) {
		return false
	}
	for _, letter := range path {
		if letter < 0x80 {
			continue
		}
		if _, ok := lookAlikes[letter]; ok || letter >= 0xe0000 {
			return false
		}
	}
	return true
}

// readingsOf are the ways that servers read a text before they decode it. One folds what the next takes as it stands, or
// drops a byte that the next keeps. It is folded with its control characters too, since %c1%1c is a backslash whose second
// byte is one, and they stay in for the next round, where the first byte may only then be decoded.
//
// It stops once they hold more than most bytes, which is more than evasive goes through.
func readingsOf(text string, step *regexp.Regexp, most int) []reading {
	reads := []reading{}
	at := map[string]int{}
	held := 0
	add := func(read string, with *regexp.Regexp) {
		if i, ok := at[read]; ok {
			if with == dots {
				reads[i].step = dots
			}
			return
		}
		if held <= most {
			at[read] = len(reads)
			reads = append(reads, reading{read, with})
			held += len(read)
		}
	}
	add(text, step)
	add(blank(text), step)
	for _, start := range append([]reading{}, reads...) {
		add(widen(start.text, asLetters), start.step)
		add(widen(start.text, asBytes), start.step)
		add(widen(start.text, asWholeBytes), start.step)
		add(widen(start.text, asHalves), start.step)
		add(widen(start.text, asHalfLetters), start.step)
		add(widen(start.text, asRest), stepUp)
		add(widen(start.text, asRestLetters), stepUp)
	}
	for _, start := range append([]reading{}, reads...) {
		for _, bytes := range []*regexp.Regexp{nil, unused, retired} {
			kept := start.text
			if bytes != nil {
				kept = bytes.ReplaceAllString(start.text, "")
			}
			add(kept, start.step)
			add(loneLeads.ReplaceAllString(kept, "${1}"), start.step)
		}
	}
	for _, start := range append([]reading{}, reads...) {
		if held > most {
			break
		}
		folded := fold(start.text)
		add(folded, start.step)
		add(cutShort(folded, overlong), start.step)
		add(cutShort(folded, overlongLast), start.step)
		add(cutShort(folded, overlongAlone), start.step)
	}
	for _, read := range append([]reading{}, reads...) {
		add(blank(read.text), read.step)
	}
	for _, read := range append([]reading{}, reads...) {
		if held > most {
			break
		}
		marked := cutStep.ReplaceAllStringFunc(strays.ReplaceAllStringFunc(read.text, orMarked), cutAt)
		if strayless := marks.Replace(marked); strayless != read.text {
			add(strayless, stepUp)
		}
	}
	return reads
}

// widen is a text with each %u002e put as the character it stands for.
func widen(text string, wide func(codes []uint16) string) string {
	return wideEscapes.ReplaceAllStringFunc(text, func(found string) string {
		codes := []uint16{}
		for _, hex := range strings.Split(strings.ToLower(strings.ReplaceAll(found, "\x00", ""))[2:], "%u") {
			code, _ := strconv.ParseUint(hex, 16, 16)
			codes = append(codes, uint16(code))
		}
		return wide(codes)
	})
}

// fold is a text with each look-alike, such as the full-width dot, put as the character it is taken for.
func fold(text string) string {
	return letters.ReplaceAllStringFunc(text, func(found string) string {
		letter := character(found)
		if letter >= 0xe0000 && letter <= 0xe0fff {
			return "\x00"
		}
		if same, ok := lookAlikes[letter]; ok {
			return same
		}
		return found
	})
}

// cutShort is a text with each ASCII character that is written in more bytes than it takes, such as %c0%ae, put as that
// character.
func cutShort(text string, overlong *regexp.Regexp) string {
	return overlong.ReplaceAllStringFunc(text, func(found string) string {
		parts := overlong.FindStringSubmatch(found)
		high := []rune(strings.Join(parts[1:6], ""))
		last := []rune(parts[6])
		return string((high[0]&1)<<6 | last[0]&0x3f)
	})
}

// lookAlikes is what each character in looks reads as, and each that shows nothing, which a server may drop, as a NUL. The
// last block of those, U+E0000 to U+E0FFF, is too long for a map.
var lookAlikes = readAs(looks)

func readAs(looks map[string]string) map[rune]string {
	read := map[rune]string{}
	for same, letters := range looks {
		for _, letter := range letters {
			read[letter] = same
		}
	}
	// Unicode's Default_Ignorable_Code_Point, and the control characters past ASCII.
	for _, unseen := range [][2]rune{
		{0x80, 0x9f}, {0xad, 0xad}, {0x34f, 0x34f}, {0x61c, 0x61c}, {0x115f, 0x1160}, {0x17b4, 0x17b5}, {0x180b, 0x180f},
		{0x200b, 0x200f}, {0x202a, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164}, {0xfe00, 0xfe0f}, {0xfeff, 0xfeff},
		{0xffa0, 0xffa0}, {0xfff0, 0xfff8}, {0x1bca0, 0x1bca3}, {0x1d173, 0x1d17a},
	} {
		for letter := unseen[0]; letter <= unseen[1]; letter++ {
			read[letter] = "\x00"
		}
	}
	return read
}

// asLetters is what %u00af names, in UTF-8, as one server writes it. Half of a character past U+FFFF is no letter, and one
// may drop it.
func asLetters(codes []uint16) string {
	return latin1(strings.ReplaceAll(string(utf16.Decode(codes)), "\ufffd", "\x00"))
}

// asBytes is what %u00af names, cut to a byte, as another does.
func asBytes(codes []uint16) string {
	each := []rune{}
	for _, code := range codes {
		each = append(each, rune(code&0xff))
	}
	return string(each)
}

// asWholeBytes is that with a NUL for half of a character past U+FFFF.
func asWholeBytes(codes []uint16) string {
	whole := strings.ReplaceAll(string(utf16.Decode(codes)), "\ufffd", "\x00")
	return asBytes(utf16.Encode([]rune(whole)))
}

// asHalves is that with a mark for each half, since a server that decodes each alone may drop both.
func asHalves(codes []uint16) string {
	each := ""
	for _, code := range codes {
		if code >= 0xd800 && code <= 0xdfff {
			each += halfMark
		} else {
			each += string(rune(code & 0xff))
		}
	}
	return each
}

// asHalfLetters is what %u00af names in UTF-8, with a mark for each half of a character past U+FFFF.
func asHalfLetters(codes []uint16) string {
	each := ""
	for _, code := range codes {
		if code >= 0xd800 && code <= 0xdfff {
			each += halfMark
		} else {
			each += latin1(string(rune(code)))
		}
	}
	return each
}

// asRest keeps the low bytes of the codes left after the server drops both halves.
func asRest(codes []uint16) string {
	return strings.ReplaceAll(asHalves(codes), halfMark, "")
}

// asRestLetters is what the rest names, in UTF-8.
func asRestLetters(codes []uint16) string {
	rest := []uint16{}
	for _, code := range codes {
		if code < 0xd800 || code > 0xdfff {
			rest = append(rest, code)
		}
	}
	return asLetters(rest)
}

// cutAt ends a cut step where a server may end it. A server that ends at one kind of stray byte drops none of that
// kind, so a name whose initials are all of one, \xc9.\xc9.\xc9tude.pdf, is no step.
func cutAt(found string) string {
	parts := cutStep.FindStringSubmatch(found)
	if isAll(parts[2], parts[4]) && isAll(parts[3], parts[4]) {
		return found
	}
	return parts[1] + "..\x00"
}

// isAll is whether a text holds this mark, and nothing else but NULs.
func isAll(text, mark string) bool {
	return strings.Contains(text, mark) && strings.Trim(text, "\x00"+mark) == ""
}

// blank is a text with each control character, space and DEL as a NUL, and no more of them in a row than a character has
// bytes.
func blank(text string) string {
	return manyBlanks.ReplaceAllString(blanks.ReplaceAllString(text, "\x00"), sixBlanks)
}

// orMarked is a mark for a stray byte, and any whole character as it stands.
func orMarked(found string) string {
	if utf8.RuneCountInString(found) > 1 {
		return found
	}
	if found < "\u00c0" {
		return laterMark
	}
	if found < "\u00f5" {
		return firstMark
	}
	if found < "\u00f8" {
		return tooHighMark
	}
	if found < "\u00fe" {
		return oldMark
	}
	return wasteMark
}

// character is the one that a match of letter spells.
func character(found string) rune {
	bytes := []byte{}
	for _, one := range strings.ReplaceAll(found, "\x00", "") {
		bytes = append(bytes, byte(one))
	}
	letter, _ := utf8.DecodeRune(bytes)
	return letter
}

// latin1 is a text with each of its bytes as a character of its own, which a pattern can name.
func latin1(text string) string {
	each := make([]rune, len(text))
	for i := 0; i < len(text); i++ {
		each[i] = rune(text[i])
	}
	return string(each)
}
