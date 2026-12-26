# Pictures of the documentation

To change a picture, edit its source, such as `docs/raa/images/login.seq`, run `make diagrams`, and commit the source with
its two pictures (`login-light.svg` and `login-dark.svg`). The build stops if a text does not fit. If the facts changed, also
change the `desc:` lines in the source and the `alt` text in the page: they are for people who cannot see the picture.

`build.py` needs only Python 3. A pre-commit hook checks that the pictures match their sources. Both formats start with
`title:` and `desc:`, ignore lines that start with `%%`, and break a line of text at `|`. The icons are listed in `build.py`.

## Steps in time: `.seq`

Nearly the syntax of Mermaid. `box` is the box with the black header; its text after `|` is a small note.

```text
participant A as Agent [agent]
participant P as Proxy | only /sync/v1 [route]
box RAA container | trust boundary
  participant G as raa-gateway [gateway]
  participant D as passless daemon [key]
end

A->>G: a request
G-->>A: an answer
G--xA: an answer that is lost
G->>G: what a part does by itself
Note over A,G: a note
opt with passkeys in Vault
  A->>G: happens only in this case
end
alt allowed {yes}
  A->>G: "either"
else not allowed {no}
  A->>G: "or"
end
loop for each site
  A->>G: "repeat"
end
```

`{yes}` and `{no}` make a condition green or red. Use them only for allowed and refused.

## Boxes and arrows: `.flow`

A picture is 1000 wide. Positions are `x y width height`, and `-` stands for no icon.

```text
height 400
group cluster 280 12 526 560 "Kubernetes cluster"
shell raa 412 12 392 532 "RAA container" "trust boundary"
card gw 438 84 340 68 gateway "raa-gateway" "port 8080"
optional idp 10 454 170 72 id "Identity|provider"
question new 260 228 226 72 - "2026-07-28 or later?"

arrow idp.right --> gw.left+20 "public keys, HTTPS" turn=391 on=0
legend 14 384 "optional"
```

- `card` is a part, `optional` a dashed one, `question` a decision, `shell` the box with the black header, `group` a plain one.
- An arrow goes from one side of a card to another, `+20` or `-20` away from the middle. `->` is plain, `-->` optional, `==>`
  thick, `<->` and `<-->` go both ways.
- For cards with more than a title and a line below it: `title x y text`, `text x y text` (`middle` at the end centres them),
  `icon name x y`, `dots x y width` for a dotted line, `yes`, `ask` or `no x y width text` for a coloured label, and
  `tick x y text`.
- `turn=391` is where an arrow bends. `label=left` (or `right`, `above`, `below`), `dx=`, `dy=` and `on=` (the part of the
  arrow, from 0) move its label.
