#pragma once

#include <string>
#include <utility>
#include <vector>

// The message format of strongSwan's VICI protocol: a tree of sections holding string values, string
// lists and nested sections. See src/libcharon/plugins/vici/README.md in the strongSwan sources.
namespace Vici
{

struct Section
{
    std::vector<std::pair<std::string, std::string>> values;
    std::vector<std::pair<std::string, std::vector<std::string>>> lists;
    std::vector<std::pair<std::string, Section>> sections;

    Section &add(const std::string &name, const std::string &value);
    Section &add(const std::string &name, const std::vector<std::string> &items);
    Section &add(const std::string &name, const Section &section);

    // Return an empty value, or nullptr for a section, if there is no such element.
    std::string value(const std::string &name) const;
    std::vector<std::string> list(const std::string &name) const;
    const Section *section(const std::string &name) const;
};

// Returns false if a name or a value is too long for the format.
bool encode(const Section &message, std::string &out);

// Returns false if the data is malformed.
bool decode(const std::string &data, Section &out);

} // namespace Vici
