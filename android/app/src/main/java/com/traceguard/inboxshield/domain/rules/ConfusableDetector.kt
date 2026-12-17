package com.traceguard.inboxshield.domain.rules

import java.text.Normalizer

object ConfusableDetector {

    private val CONFUSABLE_MAP = mapOf(
        // Cyrillic -> Latin
        '\u0430' to "a", '\u0410' to "a", // а, А
        '\u0432' to "b", '\u0412' to "b", // в, В
        '\u0435' to "e", '\u0415' to "e", // е, Е
        '\u0451' to "e", '\u0401' to "e", // ё, Ё
        '\u043A' to "k", '\u041A' to "k", // к, К
        '\u043C' to "m", '\u041C' to "m", // м, М
        '\u043D' to "h", '\u041D' to "h", // н, Н
        '\u043E' to "o", '\u041E' to "o", // о, О
        '\u0440' to "p", '\u0420' to "p", // р, Р
        '\u0441' to "c", '\u0421' to "c", // с, С
        '\u0442' to "t", '\u0422' to "t", // т, Т
        '\u0443' to "y", '\u0423' to "y", // у, У
        '\u0445' to "x", '\u0425' to "x", // х, Х
        '\u0456' to "i", '\u0406' to "i", // і, І
        '\u0458' to "j", '\u0408' to "j", // ј, Ј
        '\u0455' to "s", '\u0405' to "s", // ѕ, Ѕ
        // Greek -> Latin
        '\u03B1' to "a", '\u0391' to "a", // α, Α
        '\u03B2' to "b", '\u0392' to "b", // β, Β
        '\u03B5' to "e", '\u0395' to "e", // ε, Ε
        '\u03B6' to "z", '\u0396' to "z", // ζ, Ζ
        '\u03B7' to "n", '\u0397' to "h", // η, Η
        '\u03B9' to "i", '\u0399' to "i", // ι, Ι
        '\u03BA' to "k", '\u039A' to "k", // κ, Κ
        '\u03BC' to "m", '\u039C' to "m", // μ, Μ
        '\u03BD' to "v", '\u039D' to "n", // ν, Ν
        '\u03BF' to "o", '\u039F' to "o", // ο, Ο
        '\u03C1' to "p", '\u03A1' to "p", // ρ, Ρ
        '\u03C4' to "t", '\u03A4' to "t", // τ, Τ
        '\u03C5' to "u", '\u03A5' to "y", // υ, Υ
        '\u03C7' to "x", '\u03A7' to "x", // χ, Χ
        // Armenian lookalikes
        '\u0570' to "h", '\u0578' to "n", '\u0575' to "j", '\u0585' to "o",
        // Common leetspeak / digit-symbol substitutions
        '0' to "o", '1' to "l", '3' to "e", '5' to "s", '@' to "a", '$' to "s"
    )

    fun skeleton(input: String): String {
        if (input.isEmpty()) return ""
        val nfd = Normalizer.normalize(input, Normalizer.Form.NFD)
        val sb = StringBuilder(nfd.length)
        for (ch in nfd) {
            if (Character.getType(ch) == Character.NON_SPACING_MARK.toInt()) continue
            if (Character.isIdentifierIgnorable(ch)) continue
            val mapped = CONFUSABLE_MAP[ch] ?: ch.lowercaseChar().toString()
            sb.append(mapped)
        }
        return Normalizer.normalize(
            sb.toString().replace("rn", "m").replace("vv", "w"),
            Normalizer.Form.NFD
        )
    }

    fun hasMixedScript(token: String): Boolean {
        var hasLatin = false
        var hasCyrillicOrGreek = false
        for (ch in token) {
            val script = Character.UnicodeScript.of(ch.code)
            when (script) {
                Character.UnicodeScript.LATIN -> hasLatin = true
                Character.UnicodeScript.CYRILLIC,
                Character.UnicodeScript.GREEK,
                Character.UnicodeScript.ARMENIAN -> hasCyrillicOrGreek = true
                else -> {} // Allow Indic scripts (Tamil, Devanagari, etc.) alongside Latin
            }
        }
        return hasLatin && hasCyrillicOrGreek
    }
}
