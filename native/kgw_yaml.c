#include "kgw_native.h"

#include <yaml.h>

static void write_json_string(k_rref output, const yaml_char_t *value, size_t length) {
    static const char hex[] = "0123456789abcdef";
    k_bld_append(output, "\"", 1);
    size_t start = 0;
    for (size_t index = 0; index < length; index++) {
        unsigned char byte = value[index];
        if (byte > 31 && byte != '"' && byte != '\\') continue;
        if (index > start) k_bld_append(output, value + start, (int64_t)(index - start));
        if (byte == '"' || byte == '\\') {
            char escape[] = {'\\', (char)byte};
            k_bld_append(output, escape, sizeof(escape));
        } else {
            char escape[] = {'\\', 'u', '0', '0', hex[byte >> 4], hex[byte & 15]};
            k_bld_append(output, escape, sizeof(escape));
        }
        start = index + 1;
    }
    if (length > start) k_bld_append(output, value + start, (int64_t)(length - start));
    k_bld_append(output, "\"", 1);
}

/* Kubeconfig fields are consumed as text. YAML boolean and numeric scalars
 * deliberately retain their original spelling. Alias expansion is bounded. */
static int write_node(yaml_document_t *document, yaml_node_t *node, int depth,
                      size_t *budget, size_t *bytes, k_rref output) {
    if (!node || depth > 32 || *budget == 0) return 0;
    (*budget)--;
    switch (node->type) {
        case YAML_SCALAR_NODE:
            if (*bytes < node->data.scalar.length) return 0;
            *bytes -= node->data.scalar.length;
            write_json_string(output, node->data.scalar.value, node->data.scalar.length);
            return 1;
        case YAML_SEQUENCE_NODE:
            k_bld_append(output, "[", 1);
            for (yaml_node_item_t *item = node->data.sequence.items.start;
                 item < node->data.sequence.items.top; item++) {
                if (item != node->data.sequence.items.start) k_bld_append(output, ",", 1);
                if (!write_node(document, yaml_document_get_node(document, *item),
                                depth + 1, budget, bytes, output)) return 0;
            }
            k_bld_append(output, "]", 1);
            return 1;
        case YAML_MAPPING_NODE:
            k_bld_append(output, "{", 1);
            for (yaml_node_pair_t *pair = node->data.mapping.pairs.start;
                 pair < node->data.mapping.pairs.top; pair++) {
                yaml_node_t *key = yaml_document_get_node(document, pair->key);
                if (!key || key->type != YAML_SCALAR_NODE || *bytes < key->data.scalar.length) return 0;
                *bytes -= key->data.scalar.length;
                if (pair != node->data.mapping.pairs.start) k_bld_append(output, ",", 1);
                write_json_string(output, key->data.scalar.value, key->data.scalar.length);
                k_bld_append(output, ":", 1);
                if (!write_node(document, yaml_document_get_node(document, pair->value),
                                depth + 1, budget, bytes, output)) return 0;
            }
            k_bld_append(output, "}", 1);
            return 1;
        default:
            return 0;
    }
}

uint8_t kgw_kubeconfig_json(kgw_slice input, k_rref output) {
    if (input.len <= 0 || input.len > 4 * 1024 * 1024) return 0;
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) return 0;
    yaml_parser_set_input_string(&parser, input.data, (size_t)input.len);
    yaml_document_t document;
    int ok = yaml_parser_load(&parser, &document);
    if (ok) {
        size_t budget = 32768;
        size_t bytes = 8 * 1024 * 1024;
        yaml_node_t *root = yaml_document_get_root_node(&document);
        ok = root && root->type == YAML_MAPPING_NODE &&
             write_node(&document, root, 0, &budget, &bytes, output);
        yaml_document_delete(&document);
    }
    if (ok && !parser.stream_end_produced) {
        ok = yaml_parser_load(&parser, &document);
        if (ok) {
            ok = yaml_document_get_root_node(&document) == NULL;
            yaml_document_delete(&document);
        }
    }
    yaml_parser_delete(&parser);
    return (uint8_t)ok;
}
