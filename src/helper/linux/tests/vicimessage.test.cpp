// The encoding must match what charon expects byte for byte, and the decoder must reject anything malformed.

#include <cstdio>
#include <string>
#include <vector>

#include "../ikev2/vicimessage.h"

namespace
{

int g_failures = 0;

void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        ++g_failures;
        fprintf(stderr, "FAILED line %d: %s\n", line, expr);
    }
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

using namespace std::string_literals;

// The example from the protocol's documentation (src/libcharon/plugins/vici/README.md):
// key1 = value1, section1 = { sub-section = { key2 = value2 }, list1 = [ item1, item2 ] }
void testEncodesAsDocumented()
{
    Vici::Section subSection;
    subSection.add("key2", "value2");
    Vici::Section section;
    section.add("sub-section", subSection);
    Vici::Section message;
    message.add("key1", "value1").add("section1", section);

    std::string encoded;
    VERIFY(Vici::encode(message, encoded));
    VERIFY(encoded == "\x03\x04key1\x00\x06value1"s
                      "\x01\x08section1"s
                      "\x01\x0bsub-section"s
                      "\x03\x04key2\x00\x06value2"s
                      "\x02\x02"s);

    encoded.clear();
    VERIFY(Vici::encode(Vici::Section().add("list1", std::vector<std::string>{"item1", "item2"}), encoded));
    VERIFY(encoded == "\x04\x05list1\x05\x00\x05item1\x05\x00\x05item2\x06"s);
}

void testRoundTrip()
{
    Vici::Section child;
    child.add("state", "INSTALLED").add("empty", "").add("binary", "a\0b\n\""s);
    Vici::Section children;
    children.add("ikev2-1", child);
    Vici::Section message;
    message.add("local-vips", std::vector<std::string>{"10.120.0.1"}).add("none", std::vector<std::string>()).add("child-sas", children);
    message.add("long", std::string(0xFFFF, 'x'));

    std::string encoded;
    VERIFY(Vici::encode(message, encoded));
    Vici::Section decoded;
    VERIFY(Vici::decode(encoded, decoded));
    VERIFY(decoded.list("local-vips") == std::vector<std::string>{"10.120.0.1"});
    VERIFY(decoded.lists.size() == 2 && decoded.list("none").empty());
    VERIFY(decoded.value("long").size() == 0xFFFF);
    const Vici::Section *decodedChildren = decoded.section("child-sas");
    VERIFY(decodedChildren && decodedChildren->sections.size() == 1);
    if (decodedChildren && decodedChildren->section("ikev2-1")) {
        VERIFY(decodedChildren->section("ikev2-1")->value("state") == "INSTALLED");
        VERIFY(decodedChildren->section("ikev2-1")->value("binary") == "a\0b\n\""s);
    }
    VERIFY(decoded.section("missing") == nullptr && decoded.value("missing").empty());
}

void testRejectsWhatDoesNotFit()
{
    std::string encoded;
    VERIFY(!Vici::encode(Vici::Section().add("key", std::string(0x10000, 'x')), encoded));
    VERIFY(!Vici::encode(Vici::Section().add(std::string(0x100, 'x'), "value"), encoded));
    VERIFY(!Vici::encode(Vici::Section().add("", "value"), encoded));
}

void testRejectsMalformedData()
{
    Vici::Section inner;
    inner.add("key", "value").add("list", std::vector<std::string>{"item"});
    std::string valid;
    VERIFY(Vici::encode(Vici::Section().add("section", inner), valid));

    // Cut off anywhere, the outer section is never closed.
    Vici::Section decoded;
    for (size_t size = 1; size < valid.size(); ++size) {
        VERIFY(!Vici::decode(valid.substr(0, size), decoded));
    }
    VERIFY(Vici::decode(valid, decoded));

    VERIFY(!Vici::decode("\x02"s, decoded));               // The end of a section that was not started.
    VERIFY(!Vici::decode("\x05\x00\x01x"s, decoded));      // An item outside a list.
    VERIFY(!Vici::decode("\x07\x01x"s, decoded));          // An unknown type.
    VERIFY(!Vici::decode("\x03\x01k\xff\xffv"s, decoded)); // A length past the end.

    std::string nested;
    for (int i = 0; i < 100000; ++i) {
        nested += "\x01\x01s"s;
    }
    VERIFY(!Vici::decode(nested, decoded));
}

}  // namespace

int main()
{
    testEncodesAsDocumented();
    testRoundTrip();
    testRejectsWhatDoesNotFit();
    testRejectsMalformedData();
    if (g_failures) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("All tests passed\n");
    return 0;
}
