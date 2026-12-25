package org.mette.protocol.domain.session

import org.mette.protocol.InternalMetteApi

/**
 * Кои записи да се изхвърлят, за да останат най-много [maxEntries]: вземат се от НАЙ-ГОЛЕМИТЕ обхвати (max-min
 * справедливост), а вътре в обхвата — най-старите. Така един събеседник не може да изтласка ключовете на останалите.
 */
@InternalMetteApi
public fun <K> fairEvictions(oldestFirst: Collection<K>, maxEntries: Int, scopeOf: (K) -> String): List<K> {
    var excess = oldestFirst.size - maxEntries
    if (excess <= 0) return emptyList()
    val counts = HashMap<String, Int>()
    for (key in oldestFirst) counts[scopeOf(key)] = (counts[scopeOf(key)] ?: 0) + 1

    // най-високото ниво, при което всички обхвати, отрязани до него, се побират в лимита
    var level = 0
    var high = maxEntries
    while (level < high) {
        val middle = (level + high + 1) / 2
        if (counts.values.sumOf { minOf(it, middle).toLong() } <= maxEntries) level = middle else high = middle - 1
    }
    val evicted = ArrayList<K>(excess)
    for (key in oldestFirst) {
        if (excess == 0) break
        val scope = scopeOf(key)
        val count = counts.getValue(scope)
        if (count <= level) continue
        counts[scope] = count - 1
        evicted += key
        excess--
    }
    return evicted
}
