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
        fixed(profile)
            ?: profile.countryCode?.trim()?.uppercase()?.takeIf { it.length == 2 }
            ?: fromFlag(profile.name)

    /**
     * 3.8.27-beta.3: a country we KNOW without asking any IP database — the
     * RDX name, or for Foxy the country Mozilla gave the relay. Every Foxy
     * host is a Fastly anycast name (`akl103.m1.fastly-masque.net`) that geo
     * databases always place in the US, so a learned country must never win
     * over this. Null when the config carries no such knowledge.
     */
    fun fixed(profile: VpnProfile): String? =
        fromName(profile.name) ?: if (isFoxyLike(profile)) foxy(profile) else null

    /** Foxy relay, or anything pointing at Mozilla's Fastly MASQUE hosts. */
    fun isFoxyLike(profile: VpnProfile): Boolean =
        profile.isFoxy || isFastlyMasque(profile.address) ||
            isFastlyMasque((profile.source as? ProfileSource.Foxy)?.hostname)

    fun isFastlyMasque(host: String?): Boolean =
        host?.trim()?.lowercase()?.trimEnd('.')?.endsWith("fastly-masque.net") == true

    /** Country of a Foxy relay: Mozilla's code, then the country / city name,
     *  then the location code at the start of the host name. */
    fun foxy(profile: VpnProfile): String? {
        val src = profile.source as? ProfileSource.Foxy
        return src?.countryCode?.trim()?.uppercase()?.takeIf { it.length == 2 && it in ISO }
            ?: fromCountryName(profile.transportLabel)
            ?: fromCountryName(profile.name)
            ?: fromHost(src?.hostname)
            ?: fromHost(profile.address)
    }

    /** A plain country (or well-known city) name, English or Persian:
     *  "New Zealand", "Germany", "آلمان". Whole-text match only, so a config
     *  called "Japan fast" is not mistaken for a country name. */
    fun fromCountryName(text: String?): String? {
        val key = normalize(text ?: return null)
        if (key.isEmpty()) return null
        return COUNTRY_NAMES[key] ?: NAME_TO_CODE[key]
    }

    /** Country from a relay host: `nz-akl-wg-301` (ISO prefix), `akl103.m1…`
     *  (IATA airport), `skbo234.m1…` (ICAO airport), `us.m1…` (ISO). */
    fun fromHost(host: String?): String? {
        val h = host?.trim()?.lowercase() ?: return null
        if (h.isEmpty()) return null
        val first = h.substringBefore('.')
        val isoPrefix = Regex("""^([a-z]{2})-[a-z]{3}""").find(first)?.groupValues?.get(1)?.uppercase()
        if (isoPrefix == "UK") return "GB"
        if (isoPrefix != null && isoPrefix in ISO) return isoPrefix
        val letters = Regex("""^[a-z]+""").find(first)?.value ?: return null
        return when (letters.length) {
            2 -> letters.uppercase().let { if (it == "UK") "GB" else it.takeIf { c -> c in ISO } }
            3 -> IATA[letters]
            4 -> IATA[letters] ?: icao(letters)
            else -> null
        }
    }

    private fun icao(code: String): String? {
        ICAO_2[code.take(2)]?.let { return it }
        return when (code[0]) {
            'k' -> "US"
            'c' -> "CA"
            'y' -> "AU"
            'z' -> "CN"
            else -> null
        }
    }

    private fun normalize(text: String): String = text
        .replace('\u064A', '\u06CC').replace('\u0643', '\u06A9').replace('\u200C', ' ')
        .replace(Regex("""[\p{So}\p{Sk}]"""), " ")
        .replace(Regex("""\s+"""), " ")
        .trim().lowercase()

    private val ISO: Set<String> by lazy { java.util.Locale.getISOCountries().toSet() }

    /** Every ISO country in English and Persian, from the platform's own
     *  locale data, plus common spellings the locale data does not use. */
    private val COUNTRY_NAMES: Map<String, String> by lazy {
        val out = HashMap<String, String>()
        val fa = java.util.Locale("fa")
        for (code in java.util.Locale.getISOCountries()) {
            val loc = java.util.Locale("", code)
            runCatching { loc.getDisplayCountry(java.util.Locale.ENGLISH) }.getOrNull()
                ?.let { n -> normalize(n).takeIf { it.isNotEmpty() && it != code.lowercase() }?.let { out[it] = code } }
            runCatching { loc.getDisplayCountry(fa) }.getOrNull()
                ?.let { n -> normalize(n).takeIf { it.isNotEmpty() && it != code.lowercase() }?.let { out[it] = code } }
        }
        out.putAll(EXTRA_NAMES)
        out
    }

    private val EXTRA_NAMES: Map<String, String> = mapOf(
        "united states of america" to "US", "u.s." to "US", "u.s.a." to "US",
        "czech republic" to "CZ", "south korea" to "KR", "korea, republic of" to "KR",
        "hong kong sar china" to "HK", "türkiye" to "TR", "turkey" to "TR", "russia" to "RU",
        "vietnam" to "VN", "viet nam" to "VN", "uae" to "AE", "great britain" to "GB",
        "moldova" to "MD", "taiwan" to "TW", "macedonia" to "MK", "north macedonia" to "MK",
        "bosnia" to "BA", "ivory coast" to "CI",
        "آمریکا" to "US", "امریکا" to "US", "ایالات متحده" to "US", "ایالات متحده آمریکا" to "US",
        "آلمان" to "DE", "ترکیه" to "TR", "هلند" to "NL", "سوئد" to "SE", "فنلاند" to "FI",
        "نروژ" to "NO", "انگلیس" to "GB", "انگلستان" to "GB", "بریتانیا" to "GB", "فرانسه" to "FR",
        "ژاپن" to "JP", "کانادا" to "CA", "ایرلند" to "IE", "بلژیک" to "BE", "پرتغال" to "PT",
        "مکزیک" to "MX", "کلمبیا" to "CO", "نیوزیلند" to "NZ", "استرالیا" to "AU", "سوئیس" to "CH",
        "اتریش" to "AT", "دانمارک" to "DK", "لهستان" to "PL", "اسپانیا" to "ES", "ایتالیا" to "IT",
        "سنگاپور" to "SG", "امارات" to "AE", "روسیه" to "RU", "برزیل" to "BR", "هنگ کنگ" to "HK",
    )

    /** Mozilla VPN / Mullvad relay cities by IATA airport code (the Fastly
     *  MASQUE host names start with these). */
    private val IATA: Map<String, String> = mapOf(
        // Oceania
        "akl" to "NZ", "syd" to "AU", "mel" to "AU", "bne" to "AU", "adl" to "AU", "per" to "AU",
        // Americas
        "yyz" to "CA", "yul" to "CA", "yvr" to "CA", "yyc" to "CA", "tor" to "CA", "mtl" to "CA", "van" to "CA",
        "atl" to "US", "bos" to "US", "ord" to "US", "chi" to "US", "dfw" to "US", "dal" to "US", "den" to "US",
        "dtw" to "US", "iah" to "US", "hou" to "US", "lax" to "US", "mia" to "US", "jfk" to "US", "ewr" to "US",
        "nyc" to "US", "lga" to "US", "phx" to "US", "slc" to "US", "sea" to "US", "sjc" to "US", "sfo" to "US",
        "iad" to "US", "was" to "US", "dca" to "US", "mci" to "US", "msp" to "US", "rag" to "US", "qas" to "US",
        "uyk" to "US", "bna" to "US", "clt" to "US", "pdx" to "US", "las" to "US", "phl" to "US", "stl" to "US",
        "mex" to "MX", "qro" to "MX", "gdl" to "MX", "bog" to "CO", "scl" to "CL", "lim" to "PE",
        "gru" to "BR", "sao" to "BR", "gig" to "BR", "for" to "BR", "eze" to "AR", "bue" to "AR",
        // Europe
        "tia" to "AL", "vie" to "AT", "bru" to "BE", "sof" to "BG", "zag" to "HR", "lca" to "CY", "nic" to "CY",
        "prg" to "CZ", "cph" to "DK", "tll" to "EE", "hel" to "FI", "cdg" to "FR", "par" to "FR", "mrs" to "FR",
        "bod" to "FR", "lys" to "FR", "fra" to "DE", "ber" to "DE", "dus" to "DE", "muc" to "DE", "ham" to "DE",
        "ath" to "GR", "bud" to "HU", "kef" to "IS", "dub" to "IE", "mxp" to "IT", "mil" to "IT", "fco" to "IT",
        "rom" to "IT", "pmo" to "IT", "rix" to "LV", "vno" to "LT", "lux" to "LU", "ams" to "NL", "rtm" to "NL",
        "osl" to "NO", "svg" to "NO", "lis" to "PT", "waw" to "PL", "otp" to "RO", "buh" to "RO", "beg" to "RS",
        "bts" to "SK", "lju" to "SI", "mad" to "ES", "bcn" to "ES", "vlc" to "ES", "arn" to "SE", "sto" to "SE",
        "got" to "SE", "mmx" to "SE", "zrh" to "CH", "gva" to "CH", "ist" to "TR", "kbp" to "UA", "iev" to "UA",
        "lhr" to "GB", "lon" to "GB", "man" to "GB", "glw" to "GB", "gla" to "GB", "edi" to "GB", "kiv" to "MD",
        "skp" to "MK", "tgd" to "ME", "sjj" to "BA",
        // Asia, Middle East, Africa
        "hkg" to "HK", "nrt" to "JP", "hnd" to "JP", "tyo" to "JP", "kix" to "JP", "osa" to "JP",
        "sin" to "SG", "kul" to "MY", "bkk" to "TH", "cgk" to "ID", "jkt" to "ID", "mnl" to "PH",
        "sgn" to "VN", "han" to "VN", "icn" to "KR", "sel" to "KR", "tpe" to "TW", "bom" to "IN", "del" to "IN",
        "tlv" to "IL", "dxb" to "AE", "auh" to "AE", "jnb" to "ZA", "cpt" to "ZA", "los" to "NG", "nbo" to "KE",
        "cai" to "EG",
    )

    /** ICAO airport prefixes (4-letter Fastly codes such as skbo, mmqt, ehrd, rjtf). */
    private val ICAO_2: Map<String, String> = mapOf(
        "eg" to "GB", "ed" to "DE", "et" to "DE", "lf" to "FR", "eh" to "NL", "eb" to "BE", "el" to "LU",
        "le" to "ES", "lp" to "PT", "li" to "IT", "lo" to "AT", "ls" to "CH", "ek" to "DK", "es" to "SE",
        "en" to "NO", "ef" to "FI", "ei" to "IE", "bi" to "IS", "ep" to "PL", "lk" to "CZ", "lz" to "SK",
        "lh" to "HU", "lr" to "RO", "lb" to "BG", "lg" to "GR", "lt" to "TR", "ld" to "HR", "lj" to "SI",
        "ly" to "RS", "la" to "AL", "lc" to "CY", "ll" to "IL", "ev" to "LV", "ey" to "LT", "ee" to "EE",
        "uk" to "UA", "lu" to "MD", "lw" to "MK", "lq" to "BA", "uu" to "RU", "ul" to "RU",
        "rj" to "JP", "ro" to "JP", "rk" to "KR", "rc" to "TW", "vh" to "HK", "ws" to "SG", "wm" to "MY",
        "vt" to "TH", "wi" to "ID", "wa" to "ID", "rp" to "PH", "vv" to "VN", "vi" to "IN", "va" to "IN",
        "vo" to "IN", "ve" to "IN", "om" to "AE", "ot" to "QA", "oe" to "SA", "nz" to "NZ",
        "fa" to "ZA", "dn" to "NG", "hk" to "KE", "he" to "EG",
        "mm" to "MX", "sk" to "CO", "sc" to "CL", "sp" to "PE", "sb" to "BR", "sa" to "AR", "pa" to "US",
        "ph" to "US",
    )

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
