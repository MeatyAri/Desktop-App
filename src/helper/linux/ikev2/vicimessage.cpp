#include "vicimessage.h"

#include <cstdint>

namespace Vici
{

namespace
{

enum ElementType : uint8_t {
    kSectionStart = 1,
    kSectionEnd = 2,
    kKeyValue = 3,
    kListStart = 4,
    kListItem = 5,
    kListEnd = 6,
};

constexpr size_t kMaxNameSize = 0xFF;
constexpr size_t kMaxValueSize = 0xFFFF;
constexpr int kMaxDepth = 16;

bool appendName(std::string &out, const std::string &name)
{
    if (name.empty() || name.size() > kMaxNameSize) {
        return false;
    }
    out.push_back(static_cast<char>(name.size()));
    out += name;
    return true;
}

bool appendValue(std::string &out, const std::string &value)
{
    if (value.size() > kMaxValueSize) {
        return false;
    }
    out.push_back(static_cast<char>(value.size() >> 8));
    out.push_back(static_cast<char>(value.size() & 0xFF));
    out += value;
    return true;
}

class Reader
{
public:
    explicit Reader(const std::string &data) : data_(data) {}

    bool atEnd() const { return pos_ == data_.size(); }

    bool readType(uint8_t &type)
    {
        if (atEnd()) {
            return false;
        }
        type = static_cast<uint8_t>(data_[pos_++]);
        return true;
    }

    bool readName(std::string &name)
    {
        uint8_t size = 0;
        return readType(size) && readBytes(size, name);
    }

    bool readValue(std::string &value)
    {
        uint8_t high = 0, low = 0;
        return readType(high) && readType(low) && readBytes((static_cast<size_t>(high) << 8) | low, value);
    }

private:
    bool readBytes(size_t size, std::string &out)
    {
        if (data_.size() - pos_ < size) {
            return false;
        }
        out = data_.substr(pos_, size);
        pos_ += size;
        return true;
    }

    const std::string &data_;
    size_t pos_ = 0;
};

bool decodeList(Reader &reader, std::vector<std::string> &items)
{
    uint8_t type = 0;
    while (reader.readType(type)) {
        if (type == kListEnd) {
            return true;
        }
        std::string item;
        if (type != kListItem || !reader.readValue(item)) {
            return false;
        }
        items.push_back(std::move(item));
    }
    return false;
}

bool decodeSection(Reader &reader, Section &out, int depth)
{
    if (depth > kMaxDepth) {
        return false;
    }
    while (!reader.atEnd()) {
        uint8_t type = 0;
        reader.readType(type);
        if (type == kSectionEnd) {
            return depth > 0;
        }
        std::string name;
        if (!reader.readName(name)) {
            return false;
        }
        if (type == kKeyValue) {
            std::string value;
            if (!reader.readValue(value)) {
                return false;
            }
            out.add(name, value);
        } else if (type == kListStart) {
            std::vector<std::string> items;
            if (!decodeList(reader, items)) {
                return false;
            }
            out.add(name, items);
        } else if (type == kSectionStart) {
            Section section;
            if (!decodeSection(reader, section, depth + 1)) {
                return false;
            }
            out.add(name, section);
        } else {
            return false;
        }
    }
    return depth == 0;
}

template<class T>
const T *find(const std::vector<std::pair<std::string, T>> &elements, const std::string &name)
{
    for (const auto &element : elements) {
        if (element.first == name) {
            return &element.second;
        }
    }
    return nullptr;
}

} // namespace

Section &Section::add(const std::string &name, const std::string &value)
{
    values.emplace_back(name, value);
    return *this;
}

Section &Section::add(const std::string &name, const std::vector<std::string> &items)
{
    lists.emplace_back(name, items);
    return *this;
}

Section &Section::add(const std::string &name, const Section &section)
{
    sections.emplace_back(name, section);
    return *this;
}

std::string Section::value(const std::string &name) const
{
    const std::string *found = find(values, name);
    return found ? *found : std::string();
}

std::vector<std::string> Section::list(const std::string &name) const
{
    const std::vector<std::string> *found = find(lists, name);
    return found ? *found : std::vector<std::string>();
}

const Section *Section::section(const std::string &name) const
{
    return find(sections, name);
}

bool encode(const Section &message, std::string &out)
{
    for (const auto &[name, value] : message.values) {
        out.push_back(kKeyValue);
        if (!appendName(out, name) || !appendValue(out, value)) {
            return false;
        }
    }
    for (const auto &[name, items] : message.lists) {
        out.push_back(kListStart);
        if (!appendName(out, name)) {
            return false;
        }
        for (const auto &item : items) {
            out.push_back(kListItem);
            if (!appendValue(out, item)) {
                return false;
            }
        }
        out.push_back(kListEnd);
    }
    for (const auto &[name, section] : message.sections) {
        out.push_back(kSectionStart);
        if (!appendName(out, name) || !encode(section, out)) {
            return false;
        }
        out.push_back(kSectionEnd);
    }
    return true;
}

bool decode(const std::string &data, Section &out)
{
    out = Section();
    Reader reader(data);
    return decodeSection(reader, out, 0);
}

} // namespace Vici
