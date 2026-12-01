# Banner source

`docs/banner.png` (1280x640, also uploaded as the repository's GitHub social preview in Settings -> General) is rendered from `banner.html`
with headless Chrome (the right-hand panel is an HTML mock of the Slack notifications; there is no UI screenshot):

```sh
google-chrome --headless=new --hide-scrollbars --window-size=1280,640 --force-device-scale-factor=1 \
  --virtual-time-budget=9000 --screenshot=docs/banner.png "file://$PWD/docs/banner-src/banner.html"
```

(Fonts, Inter and JetBrains Mono, are loaded from Google Fonts at render time.)
