TARGET:=linux-glibc-amd64

BIN:=linkd

.PHONY: default
default: build/${TARGET}/${BIN}

FIND:=$(shell command -v gfind find)

WATCH?=
WATCH+=$(shell $(FIND) src -type f -name '*.c')
WATCH+=$(shell $(FIND) src -type f -name '*.h')

build/${TARGET}/${BIN}: build/${TARGET} $(WATCH)
	cd build/${TARGET} && dep install
	$(MAKE) --directory build/${TARGET} TARGET=${TARGET}

build/${TARGET}: $(WATCH) src
	rm -rf build/${TARGET}/src
	mkdir -p build/${TARGET}
	cp -rT src/              build/${TARGET}/src
	cp -rT target/common/    build/${TARGET}
	cp -rT target/${TARGET}/ build/${TARGET}

.PHONY: targets
targets:
	@ls -1 target | grep -v '^common$$'

.PHONY: clean
clean:
	rm -rf build

.PHONY: format
format:
	$(FIND) src -type f \( -name '*.c' -o -name '*.h' \) -exec clang-format -i -style=file {} +

# Never let the catch-all try to rebuild the makefiles themselves
Makefile: ;
src: ;

# Forward any other goal verbatim into the assembled target tree
.PHONY: FORCE
FORCE:
%: build/${TARGET} FORCE
	cd build/${TARGET} && dep install
	$(MAKE) --directory build/${TARGET} TARGET=${TARGET} $@
