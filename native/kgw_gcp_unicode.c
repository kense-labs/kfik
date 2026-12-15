#include "kgw_native.h"

#include <string.h>

struct unicode_range { uint32_t lo, hi; };
struct unicode_class { uint32_t offset, length; };
struct unicode_name { const char *name; int32_t id; };
struct unicode_fold { uint32_t rune, equivalents[3]; };

#include "kgw_gcp_unicode.inc"

int32_t kgw_gcp_unicode_property(kgw_slice name) {
    size_t lo = 0, hi = sizeof(unicode_names) / sizeof(unicode_names[0]);
    if (name.len <= 0) return -1;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const char *key = unicode_names[mid].name;
        size_t key_len = strlen(key);
        size_t prefix = (size_t)name.len < key_len ? (size_t)name.len : key_len;
        int order = memcmp(name.data, key, prefix);
        if (order == 0) {
            if ((size_t)name.len == key_len) return unicode_names[mid].id;
            order = (size_t)name.len < key_len ? -1 : 1;
        }
        if (order < 0) hi = mid;
        else lo = mid + 1;
    }
    return -1;
}

static const uint32_t *unicode_equivalents(uint32_t rune) {
    size_t lo = 0, hi = sizeof(unicode_folds) / sizeof(unicode_folds[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (rune == unicode_folds[mid].rune) return unicode_folds[mid].equivalents;
        if (rune < unicode_folds[mid].rune) hi = mid;
        else lo = mid + 1;
    }
    return NULL;
}

static int unicode_class_contains(struct unicode_class cls, uint32_t rune) {
    size_t lo = cls.offset, hi = cls.offset + cls.length;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (rune < unicode_ranges[mid].lo) hi = mid;
        else if (rune > unicode_ranges[mid].hi) lo = mid + 1;
        else return 1;
    }
    return 0;
}

uint8_t kgw_gcp_unicode_contains(int32_t id, uint32_t rune, uint8_t fold) {
    if (id < 0 || (size_t)id >= sizeof(unicode_classes) / sizeof(unicode_classes[0])) return 0;
    struct unicode_class cls = unicode_classes[id];
    if (unicode_class_contains(cls, rune)) return 1;
    if (!fold) return 0;
    const uint32_t *other = unicode_equivalents(rune);
    for (size_t i = 0; other && i < 3 && other[i]; i++) {
        if (unicode_class_contains(cls, other[i])) return 1;
    }
    return 0;
}

uint8_t kgw_gcp_unicode_folded_range(uint32_t lo, uint32_t hi, uint32_t rune) {
    if (lo <= rune && rune <= hi) return 1;
    const uint32_t *other = unicode_equivalents(rune);
    for (size_t i = 0; other && i < 3 && other[i]; i++) {
        if (lo <= other[i] && other[i] <= hi) return 1;
    }
    return 0;
}
