# Bloom filter + ternary search tree: tokenizer and nginx module

**Full article (German): [bogatyrev.de/tokenizer.html](https://bogatyrev.de/tokenizer.html)**

A Bloom filter answers "definitely not in the dictionary" at once. Only the rest goes to the exact search in a
ternary search tree. The same idea three times:

- `tokenizer.py`: token lookup, `ternary_offset.py`: offsets (3ⁿ − 1) / 2 for a flat array
- `dpi.py`: searches packets for signatures with a sliding window
- `nginx-module/`: an nginx module that blocks requests by URI and user agent with 403

```
python3 dpi.py
```

Building the module, with the source code of **your** nginx version (`nginx -v`):

```
cd nginx-1.28.3
./configure --with-compat --add-dynamic-module=/path/to/nginx-module --with-ld-opt="-lstdc++"
make modules
sudo cp objs/ngx_http_dpi_module.so /usr/lib/nginx/modules/
```

Load it with `load_module modules/ngx_http_dpi_module.so;`, see `nginx-module/example.conf`. Rules in `http` or
`server` apply to all levels below that have no rules of their own.

Tested with nginx 1.28.3. The URI is checked as it was sent, so `SELECT%20*` does not match `SELECT *`. This is
a fast first filter, not a replacement for a web application firewall.

## License

[MIT](LICENSE) · Alexander Bogatyrev · [bogatyrev.de](https://bogatyrev.de)
