// test_main.cpp
// Runs all client unit tests. Exit code 0 = all passed.

#include "TestFramework.h"

int main()
{
    runProtocolTests();
    runCryptoTests();
    runClientTests();

    if (test::failures == 0) {
        std::cout << "\nALL TESTS PASSED\n";
        return 0;
    }
    std::cout << '\n' << test::failures << " TEST(S) FAILED\n";
    return 1;
}
