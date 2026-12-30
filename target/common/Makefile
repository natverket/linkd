TARGET?=

BIN=linkd

SRC:=
SRC+=$(wildcard src/*.c)
SRC+=$(wildcard src/*/*.c)
SRC+=$(wildcard src/*/*/*.c)

WARN+=-Wall -Wextra -Wpedantic
WARN+=-Wshadow -Wcast-qual -Wwrite-strings -Wvla
WARN+=-Wmissing-prototypes -Wstrict-prototypes

CFLAGS?=$(WARN) -O2
LDFLAGS?=

# deps export whole libs; gc drops unused parts
CFLAGS +=-ffunction-sections -fdata-sections
LDFLAGS+=-Wl,--gc-sections

INCLUDES:=
INCLUDES+=-I src

include lib/.dep/config.mk

# optional overlay: target/<target>/Makefile.target
-include Makefile.target

CFLAGS+=$(INCLUDES)

OBJ:=$(SRC:.c=.o)
OBJ:=$(OBJ:.S=.o)

# third-party muting: only the single flag each source trips, per path;
# finwo/* deps are never muted
$(filter lib/cofyc/argparse/% lib/kgabis/parson/%,$(OBJ)): CFLAGS += -Wno-cast-qual

.PHONY: default
default: $(BIN)

%.o: %.c $(LIBS)
	$(CC) $(CFLAGS) $(@:.o=.c) -D__NAME=\"$(BIN)\" -D__TARGET=\"$(TARGET)\" -c -o $@

%.o: %.S $(LIBS)
	$(CC) $(CFLAGS) $(@:.o=.S) -c -o $@

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(OBJ) $(LDFLAGS) -o $@

.PHONY: clean
clean:
	rm -f $(OBJ) $(BIN)

.PHONY: install
install: $(BIN)
	install -Dm0755 $(BIN) $(DESTDIR)/usr/bin/$(BIN)
