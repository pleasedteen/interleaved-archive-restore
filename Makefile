# Plain-make build (no cmake required).
#
#   make            build/gwread and build/gwgen
#   make test       run the acceptance experiments (25 cases)
#   make san        same suite under ASan/UBSan with 200 mutated streams
#   make bench      requirement scenario (96 MiB x 2) through stdin
#   make bench-big  one 96 MiB single FRAG to a pipe; RSS of both binaries
#   make example    build the result-consumer example
#   make clean

CXX ?= g++
CXXFLAGS ?= -O2 -g -std=c++17 -Wall -Wextra -Wpedantic

BIN := build
COMMON := src/sha256.cpp

all: $(BIN)/gwread $(BIN)/gwgen

$(BIN):
	mkdir -p $(BIN)

$(BIN)/gwread: src/reader_main.cpp src/crc32.hpp src/sha256.hpp src/wire.hpp src/sha256.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ src/reader_main.cpp $(COMMON)

$(BIN)/gwgen: src/generator_main.cpp src/crc32.hpp src/sha256.hpp src/wire.hpp src/sha256.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ src/generator_main.cpp $(COMMON)

$(BIN)/gwread_san: src/reader_main.cpp src/crc32.hpp src/sha256.hpp src/wire.hpp src/sha256.cpp | $(BIN)
	$(CXX) -O1 -g -std=c++17 -fsanitize=address,undefined -fno-omit-frame-pointer \
		-o $@ src/reader_main.cpp $(COMMON)

test: all
	python3 -I tests/run_tests.py --reader $(BIN)/gwread --gen $(BIN)/gwgen

san: $(BIN)/gwread_san
	python3 -I tests/run_tests.py --reader $(BIN)/gwread_san --gen $(BIN)/gwgen --fuzz 200

bench: all
	bash scripts/bench_streaming.sh $(BIN)/gwread $(BIN)/gwgen

bench-big: all
	bash scripts/bench_big_fragment.sh $(BIN)/gwread $(BIN)/gwgen

example: | $(BIN)
	$(CXX) -std=c++17 -O2 -o $(BIN)/read_results examples/read_results.cpp -lcrypto

clean:
	rm -rf $(BIN)

.PHONY: all test san bench bench-big example clean
