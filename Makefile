CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -O2 $(shell pkg-config --cflags libpjproject)
LDFLAGS  := $(shell pkg-config --static --libs libpjproject)

all: build/sipgen build/test_xfrm build/mock_pcscf build/test_phase3

build/sipgen: src/main.cpp src/ipsec_module.cpp src/ipsec_module.hpp src/xfrm_manager.cpp src/xfrm_manager.hpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) src/main.cpp src/ipsec_module.cpp src/xfrm_manager.cpp -o $@ $(LDFLAGS)

build/test_xfrm: src/test_xfrm.cpp src/xfrm_manager.cpp src/xfrm_manager.hpp
	@mkdir -p build
	$(CXX) -std=c++17 -Wall -Wextra -O2 src/test_xfrm.cpp src/xfrm_manager.cpp -o $@

build/mock_pcscf: src/mock_pcscf.cpp
	@mkdir -p build
	$(CXX) -std=c++17 -Wall -Wextra -O2 src/mock_pcscf.cpp -o $@

build/test_phase3: src/test_phase3.cpp src/ipsec_module.cpp src/ipsec_module.hpp src/xfrm_manager.cpp src/xfrm_manager.hpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) src/test_phase3.cpp src/ipsec_module.cpp src/xfrm_manager.cpp -o $@ $(LDFLAGS)

clean:
	rm -rf build

.PHONY: all clean
