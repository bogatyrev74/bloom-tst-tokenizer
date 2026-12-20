#include <vector>
#include <string>
#include <memory>
#include <cstring>
#include <cstdint>

extern "C" {
    #include <ngx_config.h>
    #include <ngx_core.h>
    #include <ngx_http.h>
}

/* ============================================================================
 * 1. Algorithmus: Bloom Filter (zur schnellen O(1)-Filterung von reinem Datenverkehr)
 * ============================================================================ */
class BloomFilter {
private:
    std::vector<bool> bitset;
    size_t size;

    uint32_t hash1(const char* str, size_t len) const {
        uint32_t hash = 5381;
        for (size_t i = 0; i < len; ++i) {
            hash = ((hash << 5) + hash) + static_cast<unsigned char>(tolower(str[i]));
        }
        return hash;
    }

    uint32_t hash2(const char* str, size_t len) const {
        uint32_t hash = 0;
        for (size_t i = 0; i < len; ++i) {
            hash = static_cast<unsigned char>(tolower(str[i])) + (hash << 6) + (hash << 16) - hash;
        }
        return hash;
    }

public:
    BloomFilter(size_t bits = 8192) : size(bits) {
        bitset.resize(bits, false);
    }

    void add(const std::string& key) {
        if (key.empty()) return;
        bitset[hash1(key.c_str(), key.length()) % size] = true;
        bitset[hash2(key.c_str(), key.length()) % size] = true;
    }

    bool contains_ngram(const char* str, size_t len) const {
        if (len == 0) return false;
        bool h1 = bitset[hash1(str, len) % size];
        bool h2 = bitset[hash2(str, len) % size];
        return h1 && h2;
    }
};

/* ============================================================================
 * 2. Algorithmus: Ternary Search Tree (TST) für präzise Mustersuche
 * ============================================================================ */
struct TSTNode {
    char splitchar;
    ngx_uint_t rule_id;
    std::shared_ptr<TSTNode> left;
    std::shared_ptr<TSTNode> mid;
    std::shared_ptr<TSTNode> right;

    TSTNode(char ch) : splitchar(ch), rule_id(0), left(nullptr), mid(nullptr), right(nullptr) {}
};

class TSTree {
private:
    std::shared_ptr<TSTNode> root;

    std::shared_ptr<TSTNode> insert(std::shared_ptr<TSTNode> node, const char* s, ngx_uint_t rule_id) {
        char ch = tolower(*s);
        if (node == nullptr) {
            node = std::make_shared<TSTNode>(ch);
        }

        if (ch < node->splitchar) {
            node->left = insert(node->left, s, rule_id);
        } else if (ch > node->splitchar) {
            node->right = insert(node->right, s, rule_id);
        } else {
            if (*(s + 1) != '\0') {
                node->mid = insert(node->mid, s + 1, rule_id);
            } else {
                node->rule_id = rule_id;
            }
        }
        return node;
    }

public:
    TSTree() : root(nullptr) {}

    void add_pattern(const std::string& pattern, ngx_uint_t rule_id) {
        if (!pattern.empty()) {
            root = insert(root, pattern.c_str(), rule_id);
        }
    }

    /* Finden einer genauen Präfix-/Teilzeichenfolge-Übereinstimmung in TST */
    ngx_uint_t search_substring(const char* text, size_t text_len) const {
        if (!root || text_len == 0) return 0;

        for (size_t i = 0; i < text_len; ++i) {
            std::shared_ptr<TSTNode> curr = root;
            size_t j = i;

            while (curr && j < text_len) {
                char ch = tolower(text[j]);
                if (ch < curr->splitchar) {
                    curr = curr->left;
                } else if (ch > curr->splitchar) {
                    curr = curr->right;
                } else {
                    if (curr->rule_id != 0) {
                        return curr->rule_id; /* Signaturübereinstimmung gefunden! */
                    }
                    curr = curr->mid;
                    j++;
                }
            }
        }
        return 0;
    }
};

/* ============================================================================
 * 3. Konfigurationsstruktur des Nginx-Moduls
 * ============================================================================ */
typedef struct {
    ngx_flag_t    enable;
    BloomFilter  *bf;
    TSTree       *tst_uri;
    TSTree       *tst_ua;
    size_t        min_ngram_len;
    ngx_flag_t    has_rules;
} ngx_http_dpi_loc_conf_t;

/* Nginx-Funktionsprototypen */
static ngx_int_t ngx_http_dpi_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_dpi_init(ngx_conf_t *cf);
static void *ngx_http_dpi_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_dpi_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child);
static char *ngx_http_dpi_block_pattern(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_dpi_block_ua(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

/* Modulanweisungen */
static ngx_command_t ngx_http_dpi_commands[] = {

    { ngx_string("dpi_inspect"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_dpi_loc_conf_t, enable),
      NULL },

    { ngx_string("dpi_block_pattern"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_dpi_block_pattern,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("dpi_block_ua"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE2,
      ngx_http_dpi_block_ua,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    ngx_null_command
};

static ngx_http_module_t ngx_http_dpi_module_ctx = {
    NULL,                          /* preconfiguration */
    ngx_http_dpi_init,             /* postconfiguration */
    NULL,                          /* create main configuration */
    NULL,                          /* init main configuration */
    NULL,                          /* create server configuration */
    NULL,                          /* merge server configuration */
    ngx_http_dpi_create_loc_conf,  /* create location configuration */
    ngx_http_dpi_merge_loc_conf    /* merge location configuration */
};

ngx_module_t ngx_http_dpi_module = {
    NGX_MODULE_V1,
    &ngx_http_dpi_module_ctx,
    ngx_http_dpi_commands,
    NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    NGX_MODULE_V1_PADDING
};

/* Initialisierung der Konfigurationsstruktur */
static void *
ngx_http_dpi_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_dpi_loc_conf_t *conf;

    conf = (ngx_http_dpi_loc_conf_t *)ngx_pcalloc(cf->pool, sizeof(ngx_http_dpi_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->enable = NGX_CONF_UNSET;
    conf->bf = new BloomFilter();
    conf->tst_uri = new TSTree();
    conf->tst_ua = new TSTree();
    conf->min_ngram_len = 3;

    return conf;
}

static char *
ngx_http_dpi_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_dpi_loc_conf_t *prev = (ngx_http_dpi_loc_conf_t *)parent;
    ngx_http_dpi_loc_conf_t *conf = (ngx_http_dpi_loc_conf_t *)child;

    ngx_conf_merge_value(conf->enable, prev->enable, 0);

    /* Ohne eigene Regeln gelten die der übergeordneten Ebene (http, server) */
    if (!conf->has_rules && prev->has_rules) {
        conf->bf = prev->bf;
        conf->tst_uri = prev->tst_uri;
        conf->tst_ua = prev->tst_ua;
        conf->has_rules = 1;
    }

    return NGX_CONF_OK;
}

/* Regeln zu BloomFilter und TSTree (URI) hinzufügen */
static char *
ngx_http_dpi_block_pattern(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_dpi_loc_conf_t *lcf = (ngx_http_dpi_loc_conf_t *)conf;
    ngx_str_t               *value = (ngx_str_t *) cf->args->elts;

    std::string pattern((char *)value[1].data, value[1].len);
    ngx_uint_t rule_id = ngx_atoi(value[2].data, value[2].len);

    if (rule_id == (ngx_uint_t) NGX_ERROR) {
        return (char *) "invalid rule ID";
    }

    /* Zur vorläufigen Prüfung 3 Gramm zum Bloom Filter hinzufügen */
    for (size_t i = 0; i + lcf->min_ngram_len <= pattern.length(); ++i) {
        lcf->bf->add(pattern.substr(i, lcf->min_ngram_len));
    }

    /* Das gesamte Muster zu TST hinzufügen */
    lcf->tst_uri->add_pattern(pattern, rule_id);

    lcf->has_rules = 1;
    return NGX_CONF_OK;
}

/* Hinzufügen von Regeln zu BloomFilter und TSTree (User-Agent) */
static char *
ngx_http_dpi_block_ua(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_dpi_loc_conf_t *lcf = (ngx_http_dpi_loc_conf_t *)conf;
    ngx_str_t               *value = (ngx_str_t *) cf->args->elts;

    std::string pattern((char *)value[1].data, value[1].len);
    ngx_uint_t rule_id = ngx_atoi(value[2].data, value[2].len);

    if (rule_id == (ngx_uint_t) NGX_ERROR) {
        return (char *) "invalid rule ID";
    }

    for (size_t i = 0; i + lcf->min_ngram_len <= pattern.length(); ++i) {
        lcf->bf->add(pattern.substr(i, lcf->min_ngram_len));
    }

    lcf->tst_ua->add_pattern(pattern, rule_id);
    lcf->has_rules = 1;

    return NGX_CONF_OK;
}

/* Registrierung in ACCESS_PHASE */
static ngx_int_t
ngx_http_dpi_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = (ngx_http_core_main_conf_t *)ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = (ngx_http_handler_pt *)ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_dpi_handler;

    return NGX_OK;
}

/* ============================================================================
 * 4. Inspektionscontroller (Bloom Filter Fast-Path -> TST-Suche)
 * ============================================================================ */
static ngx_int_t
ngx_http_dpi_handler(ngx_http_request_t *r)
{
    ngx_http_dpi_loc_conf_t *lcf;
    lcf = (ngx_http_dpi_loc_conf_t *)ngx_http_get_module_loc_conf(r, ngx_http_dpi_module);

    if (lcf == NULL || !lcf->enable) {
        return NGX_DECLINED;
    }

    /* --- URI-PRÜFUNG --- */
    if (r->unparsed_uri.len >= lcf->min_ngram_len) {
        const char* uri_str = (char*) r->unparsed_uri.data;
        size_t uri_len = r->unparsed_uri.len;
        bool possible_threat = false;

        /* PHASE 1: Bloom-Filter – Schnelle N-Gramm-Prüfung */
        for (size_t i = 0; i + lcf->min_ngram_len <= uri_len; ++i) {
            if (lcf->bf->contains_ngram(uri_str + i, lcf->min_ngram_len)) {
                possible_threat = true;
                break;
            }
        }

        /* PHASE 2: Wenn Bloom Filter verdächtig ist -> TST ausführen */
        if (possible_threat) {
            ngx_uint_t matched_rule = lcf->tst_uri->search_substring(uri_str, uri_len);
            if (matched_rule != 0) {
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                              "[DPI Module] Threat detected in URI via Bloom+TST! Rule ID: %ui, URI: \"%V\"",
                              matched_rule, &r->unparsed_uri);
                return NGX_HTTP_FORBIDDEN;
            }
        }
    }

    /* --- BENUTZER-AGENT-PRÜFUNG --- */
    if (r->headers_in.user_agent != NULL && r->headers_in.user_agent->value.len >= lcf->min_ngram_len) {
        const char* ua_str = (char*) r->headers_in.user_agent->value.data;
        size_t ua_len = r->headers_in.user_agent->value.len;
        bool possible_threat = false;

        for (size_t i = 0; i + lcf->min_ngram_len <= ua_len; ++i) {
            if (lcf->bf->contains_ngram(ua_str + i, lcf->min_ngram_len)) {
                possible_threat = true;
                break;
            }
        }

        if (possible_threat) {
            ngx_uint_t matched_rule = lcf->tst_ua->search_substring(ua_str, ua_len);
            if (matched_rule != 0) {
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                              "[DPI Module] Threat detected in User-Agent via Bloom+TST! Rule ID: %ui, UA: \"%V\"",
                              matched_rule, &r->headers_in.user_agent->value);
                return NGX_HTTP_FORBIDDEN;
            }
        }
    }

    return NGX_DECLINED;
}
