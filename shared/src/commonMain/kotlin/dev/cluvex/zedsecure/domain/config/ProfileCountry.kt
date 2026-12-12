package dev.cluvex.zedsecure.domain.config

object ProfileCountry {
    private const val FIRST_INDICATOR = 0x1F1E6
    private const val LAST_INDICATOR = 0x1F1FF

    /**
     * Rdx 3.8.26: the country written in our own config names wins over any
     * IP-database answer. Public geo databases mislabel some of our servers
     * (ServerQ Frankfurt showed the US flag, ServerQ New York the Turkish one)
     * and Cloudflare-fronted configs always looked American.
     */
    fun of(profile: VpnProfile): String? =
        fromName(profile.name)
            ?: profile.countryCode?.trim()?.uppercase()?.takeIf { it.length == 2 }
            ?: (profile.source as? ProfileSource.Foxy)?.countryCode?.trim()?.uppercase()
                ?.takeIf { it.length == 2 }
            ?: fromFlag(profile.name)

    /** Country of an RDX-named config: `❖ RDX ❖ <Country> ⟫ <Protocol>`.
     *  A trailing number (`Turkey 2`, `USA 2`) is ignored. Null when the
     *  name does not follow the pattern or the word is unknown. */
    fun fromName(name: String): String? {
        val m = RDX_NAME.find(name) ?: return null
        val word = m.groupValues[1].trim()
            .replace(TRAILING_NUMBER, "")
            .trim()
            .lowercase()
        if (word.isEmpty()) return null
        NAME_TO_CODE[word]?.let { return it }
        // Already an ISO code, e.g. "❖ RDX ❖ DE ⟫ …"
        val upper = word.uppercase()
        return upper.takeIf { it.length == 2 && it in KNOWN_CODES }
    }

    private val TRAILING_NUMBER = Regex("""\s*\d+$""")
    private val RDX_NAME = Regex("""❖\s*RDX\s*❖\s*([^⟫»|]+?)\s*(?:⟫|»|\||$)""", RegexOption.IGNORE_CASE)

    private val NAME_TO_CODE: Map<String, String> = mapOf(
        // CF configs (vpn.hosinrdx.ir) exit from our Stockholm server.
        "cf" to "SE", "cloudflare" to "SE",
        "sweden" to "SE", "stockholm" to "SE",
        "usa" to "US", "us" to "US", "america" to "US", "united states" to "US", "new york" to "US",
        "germany" to "DE", "frankfurt" to "DE",
        "turkey" to "TR", "türkiye" to "TR", "turkiye" to "TR", "istanbul" to "TR",
        "netherlands" to "NL", "holland" to "NL", "amsterdam" to "NL",
        "uk" to "GB", "united kingdom" to "GB", "england" to "GB", "london" to "GB",
        "france" to "FR", "paris" to "FR",
        "finland" to "FI", "helsinki" to "FI",
        "ireland" to "IE", "spain" to "ES", "italy" to "IT", "poland" to "PL",
        "austria" to "AT", "switzerland" to "CH", "norway" to "NO", "denmark" to "DK",
        "canada" to "CA", "japan" to "JP", "singapore" to "SG", "thailand" to "TH",
        "uae" to "AE", "dubai" to "AE", "russia" to "RU", "armenia" to "AM",
        "iran" to "IR", "india" to "IN", "hong kong" to "HK", "albania" to "AL",
        "romania" to "RO", "bulgaria" to "BG", "latvia" to "LV", "lithuania" to "LT",
        "estonia" to "EE", "czechia" to "CZ", "hungary" to "HU", "greece" to "GR",
        "australia" to "AU", "brazil" to "BR", "korea" to "KR", "south korea" to "KR",
    )

    private val KNOWN_CODES: Set<String> = NAME_TO_CODE.values.toSet()

    fun fromFlag(text: String): String? {
        var i = 0
        var previous = -1
        while (i < text.length) {
            val cp = text.codePointAt(i)
            val letter = if (cp in FIRST_INDICATOR..LAST_INDICATOR) cp - FIRST_INDICATOR else -1
            if (letter >= 0 && previous >= 0) return "${'A' + previous}${'A' + letter}"
            previous = letter
            i += Character.charCount(cp)
        }
        return null
    }
}
