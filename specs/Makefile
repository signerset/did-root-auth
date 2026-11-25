# Builds the Internet-Draft sources in this folder (kramdown-rfc Markdown)
# into RFC XML, HTML and plain text under build/, which git ignores.
#
#   make tools   install kramdown-rfc and xml2rfc into ../.local/ (once)
#   make         build build/sign-in-with-key.html and .txt
#   make clean   remove build/
#
# The tools live in ../.local/, which git ignores; delete it to remove them.
# The pins in `tools` let them run on macOS's own Ruby 2.6 and Python 3.9:
# current json_pure and connection_pool need a newer Ruby, and xml2rfc
# releases after 3.31.0 need Python 3.10. With newer interpreters the pins
# can go. kramdown-rfc fetches each cited RFC's bibliographic entry from
# bib.ietf.org and caches it in ../.local/refcache; only reference names are
# sent, never the draft.

DRAFTS := sign-in-with-key

HERE  := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
LOCAL := $(abspath $(HERE)../.local)
OUT   := build

export GEM_HOME := $(LOCAL)/gems
export GEM_PATH := $(LOCAL)/gems
export KRAMDOWN_REFCACHEDIR := $(LOCAL)/refcache
# macOS's Python links LibreSSL, which makes urllib3 warn on every run.
export PYTHONWARNINGS := ignore:urllib3 v2 only supports OpenSSL

KRAMDOWN := $(LOCAL)/gems/bin/kramdown-rfc
XML2RFC  := $(LOCAL)/venv/bin/xml2rfc

.PHONY: all clean tools
# Keep the RFC XML: it is what gets submitted.
.PRECIOUS: $(OUT)/%.xml
all: $(foreach d,$(DRAFTS),$(OUT)/$(d).html $(OUT)/$(d).txt)

$(OUT)/%.xml: %.md | $(OUT)
	$(KRAMDOWN) $< > $@.tmp && mv $@.tmp $@

$(OUT)/%.html: $(OUT)/%.xml
	$(XML2RFC) --html $< -o $@

$(OUT)/%.txt: $(OUT)/%.xml
	$(XML2RFC) --text $< -o $@

$(OUT):
	mkdir -p $@

clean:
	rm -rf $(OUT)

tools:
	mkdir -p $(LOCAL)
	python3 -m venv $(LOCAL)/venv
	$(LOCAL)/venv/bin/pip install --disable-pip-version-check xml2rfc==3.31.0
	gem install --no-document --conservative json_pure -v '< 2.8'
	gem install --no-document --conservative connection_pool -v '< 3'
	gem install --no-document --conservative kramdown-rfc
