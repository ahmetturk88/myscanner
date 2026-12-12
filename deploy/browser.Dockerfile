# The screenshot browser with fonts for Arabic, Chinese, Japanese, Korean and emoji: the base image
# has only DejaVu, so those pages were drawn as empty boxes. Debian's own packages, nothing else.
# No fc-cache: the image has fontconfig's library but not its tools, and Chrome scans the fonts itself.
FROM chromedp/headless-shell@sha256:2d349b544a1ea6b5b5fd7c0fe99215ff662339c57407ee2e8c0a11af93516b04
RUN apt-get update && apt-get install -y --no-install-recommends fonts-noto-core fonts-noto-cjk fonts-noto-color-emoji \
    && rm -rf /var/lib/apt/lists/*
