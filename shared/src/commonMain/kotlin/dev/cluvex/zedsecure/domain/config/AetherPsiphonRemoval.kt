package dev.cluvex.zedsecure.domain.config

/**
 * 3.8.27-beta.4: the second Psiphon binary that Aether chained profiles
 * started (libpsiphon-tunnel-core.so) is no longer shipped, so every
 * Psiphon flag is dropped from Aether arguments. Profiles saved or
 * imported on older builds (aether://…&psiphon=chain, manual "Psiphon
 * chain/reverse/only") keep working as plain Aether — a one-way,
 * silent migration applied every time the arguments are built.
 * Plain Psiphon profiles (psiphon://, its own engine) are not affected.
 */
object AetherPsiphonRemoval {
    private val booleanFlags = setOf("--psiphon", "--psiphon-reverse", "--psiphon-only")
    private val valueFlags = setOf(
        "--psiphon-mode", "--psiphon-server-entries", "--psiphon-cdn-ips",
        "--psiphon-cdn-sni", "--psiphon-cdn-sets", "--psiphon-region", "--psiphon-bind",
    )

    fun strip(args: List<String>): List<String> {
        if (args.none { it.startsWith("--psiphon") }) return args
        val out = ArrayList<String>(args.size)
        var i = 0
        while (i < args.size) {
            val a = args[i]
            val flag = a.substringBefore('=')
            when {
                flag in booleanFlags -> i += 1
                flag in valueFlags -> i += if ('=' in a) 1 else 2
                a.startsWith("--psiphon") -> i += 1
                else -> { out += a; i += 1 }
            }
        }
        return out
    }

    fun strip(profile: AetherProfile): AetherProfile {
        val clean = strip(profile.args)
        return if (clean == profile.args) profile else profile.copy(args = clean)
    }
}
