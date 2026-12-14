#include "x64_disasm.h"

#include "lua_mem_utils.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <sstream>

namespace {

LuaApi g_api{};
const std::atomic<bool>* g_abort = nullptr;

const char* const kReg64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
};
const char* const kReg32[16] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
};
const char* const kReg16[16] = {
    "ax",  "cx",  "dx",  "bx",  "sp",  "bp",  "si",  "di",
    "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"
};
const char* const kReg8Rex[16] = {
    "al",  "cl",  "dl",  "bl",  "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"
};
const char* const kReg8NoRex[8] = {
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"
};
const char* const kJccNames[16] = {
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"
};
const char* const kSetccNames[16] = {
    "seto", "setno", "setb", "setae", "sete", "setne", "setbe", "seta",
    "sets", "setns", "setp", "setnp", "setl", "setge", "setle", "setg"
};
const char* const kCmovccNames[16] = {
    "cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova",
    "cmovs", "cmovns", "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg"
};
const char* const kXmmReg[16] = {
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
    "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
};
const char* const kYmmReg[16] = {
    "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
    "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
};

std::string HexSigned(std::int64_t v) {
    char buf[32]{};
    if (v < 0) {
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "- 0x%llX", static_cast<unsigned long long>(-v));
    } else {
        _snprintf_s(buf, sizeof(buf), _TRUNCATE, "+ 0x%llX", static_cast<unsigned long long>(v));
    }
    return buf;
}

std::string HexU64(std::uint64_t v) {
    char buf[32]{};
    _snprintf_s(buf, sizeof(buf), _TRUNCATE, "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

const char* RegName(int idx, int bits, bool hasRex) {
    idx &= 15;
    if (bits == 8) {
        if (!hasRex && idx < 8)
            return kReg8NoRex[idx];
        return kReg8Rex[idx];
    }
    if (bits == 16)
        return kReg16[idx];
    if (bits == 32)
        return kReg32[idx];
    return kReg64[idx];
}

struct ModRmInfo {
    std::size_t len = 1; // at least ModR/M byte
    bool isMem = false;
    bool isRipRel = false;
    std::size_t dispOff = 0; // relative to ModR/M byte start
    std::size_t dispSize = 0;
    std::int32_t disp32 = 0;
    int regField = 0;
    std::string rmStr;
};

bool ParseModRm(const std::uint8_t* p, std::size_t avail, std::uintptr_t insnEndBase,
                bool rexR, bool rexX, bool rexB, int regBits, int rmBits, bool hasRex,
                const char* ptrSizePrefix, ModRmInfo& out, bool rmIsXmm = false, bool rmIsYmm = false) {
    if (avail < 1)
        return false;
    const std::uint8_t modrm = p[0];
    const int mod = (modrm >> 6) & 3;
    const int reg = ((modrm >> 3) & 7) | (rexR ? 8 : 0);
    const int rm = (modrm & 7) | (rexB ? 8 : 0);
    out.regField = reg;
    out.len = 1;

    if (mod == 3) {
        out.isMem = false;
        if (rmIsYmm)
            out.rmStr = kYmmReg[rm & 15];
        else if (rmIsXmm)
            out.rmStr = kXmmReg[rm & 15];
        else
            out.rmStr = RegName(rm, rmBits, hasRex);
        return true;
    }

    out.isMem = true;
    const int rmLow = modrm & 7;
    std::string inner;

    if (rmLow == 4) {
        // SIB present
        if (avail < 2)
            return false;
        const std::uint8_t sib = p[1];
        out.len = 2;
        const int scale = 1 << ((sib >> 6) & 3);
        const int index = ((sib >> 3) & 7) | (rexX ? 8 : 0);
        const int base = (sib & 7) | (rexB ? 8 : 0);
        const int baseLow = sib & 7;
        const int indexLow = (sib >> 3) & 7;

        bool hasBase = !(mod == 0 && baseLow == 5);
        bool hasIndex = !(indexLow == 4 && !rexX);

        if (hasBase)
            inner += kReg64[base];
        if (hasIndex) {
            if (!inner.empty())
                inner += " + ";
            inner += kReg64[index];
            if (scale > 1) {
                char sbuf[8]{};
                _snprintf_s(sbuf, sizeof(sbuf), _TRUNCATE, "*%d", scale);
                inner += sbuf;
            }
        }
        if (mod == 0 && baseLow == 5) {
            if (avail < out.len + 4)
                return false;
            std::int32_t d = 0;
            std::memcpy(&d, p + out.len, 4);
            out.dispOff = out.len;
            out.dispSize = 4;
            out.disp32 = d;
            out.len += 4;
            if (inner.empty())
                inner = HexU64(static_cast<std::uint32_t>(d));
            else
                inner += " " + HexSigned(d);
        }
    } else if (mod == 0 && rmLow == 5) {
        // RIP + disp32
        if (avail < 5)
            return false;
        std::int32_t d = 0;
        std::memcpy(&d, p + 1, 4);
        out.isRipRel = true;
        out.dispOff = 1;
        out.dispSize = 4;
        out.disp32 = d;
        out.len = 5;
        inner = "rip " + HexSigned(d);
        (void)insnEndBase;
    } else {
        inner = kReg64[rm];
    }

    if (mod == 1) {
        if (avail < out.len + 1)
            return false;
        const std::int8_t d8 = static_cast<std::int8_t>(p[out.len]);
        out.dispOff = out.len;
        out.dispSize = 1;
        out.disp32 = d8;
        out.len += 1;
        if (d8 != 0)
            inner += " " + HexSigned(d8);
    } else if (mod == 2) {
        if (avail < out.len + 4)
            return false;
        std::int32_t d32 = 0;
        std::memcpy(&d32, p + out.len, 4);
        out.dispOff = out.len;
        out.dispSize = 4;
        out.disp32 = d32;
        out.len += 4;
        if (d32 != 0)
            inner += " " + HexSigned(d32);
    }

    out.rmStr = std::string(ptrSizePrefix ? ptrSizePrefix : "") + "[" + inner + "]";
    (void)regBits;
    return true;
}

const char* SizePrefix(int bits) {
    if (bits == 8) return "byte ptr ";
    if (bits == 16) return "word ptr ";
    if (bits == 32) return "dword ptr ";
    if (bits == 128) return "xmmword ptr ";
    if (bits == 256) return "ymmword ptr ";
    return "qword ptr ";
}

const char* SseSuffix(bool pfx66, bool pfxF2, bool pfxF3, int& outMemBits) {
    if (pfxF3) { outMemBits = 32; return "ss"; }
    if (pfxF2) { outMemBits = 64; return "sd"; }
    if (pfx66) { outMemBits = 128; return "pd"; }
    outMemBits = 128;
    return "ps";
}

} // namespace

bool X64_Decode(std::uintptr_t addr, const std::uint8_t* code, std::size_t maxLen, X64Insn& out) {
    out = {};
    out.addr = addr;
    if (!code || maxLen == 0)
        return false;

    const std::size_t limit = maxLen > 15 ? 15 : maxLen;
    std::size_t pos = 0;

    bool pfxLock = false;
    bool pfx66 = false;
    bool pfx67 = false;
    bool pfxF2 = false;
    bool pfxF3 = false;
    while (pos < limit) {
        const std::uint8_t b = code[pos];
        if (b == 0x66) { pfx66 = true; ++pos; }
        else if (b == 0x67) { pfx67 = true; ++pos; }
        else if (b == 0xF0) { pfxLock = true; ++pos; }
        else if (b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) { ++pos; }
        else if (b == 0xF2) { pfxF2 = true; ++pos; }
        else if (b == 0xF3) { pfxF3 = true; ++pos; }
        else break;
    }

    bool hasRex = false;
    bool rexW = false, rexR = false, rexX = false, rexB = false;
    if (pos < limit && (code[pos] & 0xF0) == 0x40) {
        hasRex = true;
        const std::uint8_t r = code[pos];
        rexW = (r & 8) != 0;
        rexR = (r & 4) != 0;
        rexX = (r & 2) != 0;
        rexB = (r & 1) != 0;
        ++pos;
    }

    if (pos >= limit)
        return false;

    const int opBits = rexW ? 64 : (pfx66 ? 16 : 32);
    const std::uint8_t op = code[pos++];
    bool decoded = false;

    auto finish = [&](std::size_t len) {
        if (len == 0 || len > limit)
            return false;
        out.length = len;
        std::memcpy(out.bytes, code, len);
        if (out.hasRipTarget && out.ripDispSize == 4) {
            std::int32_t d = 0;
            std::memcpy(&d, code + out.ripDispOffset, 4);
            out.target = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(addr + len) + static_cast<std::int64_t>(d));
        } else if (out.hasRipTarget && out.ripDispSize == 1) {
            const std::int8_t d = static_cast<std::int8_t>(code[out.ripDispOffset]);
            out.target = static_cast<std::uintptr_t>(
                static_cast<std::int64_t>(addr + len) + static_cast<std::int64_t>(d));
        }
        return true;
    };

    auto applyLock = [&]() {
        if (pfxLock && out.mnemonic.rfind("lock ", 0) != 0)
            out.mnemonic = "lock " + out.mnemonic;
    };

    auto decodeRmEx = [&](int rmBits, ModRmInfo& m, bool rmIsXmm, bool rmIsYmm) -> bool {
        if (!ParseModRm(code + pos, limit - pos, 0, rexR, rexX, rexB, rmBits, rmBits, hasRex,
                        SizePrefix(rmBits), m, rmIsXmm, rmIsYmm))
            return false;
        if (m.isRipRel) {
            out.hasRipTarget = true;
            out.ripDispOffset = pos + m.dispOff;
            out.ripDispSize = 4;
        }
        pos += m.len;
        return true;
    };

    auto decodeRm = [&](int rmBits, ModRmInfo& m) -> bool {
        return decodeRmEx(rmBits, m, false, false);
    };

    // VEX 2-byte (C5) or 3-byte (C4) prefixes in 64-bit mode (only if no legacy REX prefix)
    if (!hasRex && (op == 0xC4 || op == 0xC5)) {
        std::uint8_t mapSelect = 1; // 0F
        std::uint8_t vexPP = 0;
        std::uint8_t vexL = 0;
        std::uint8_t vvvv = 0;
        bool vexW = false;
        bool okVex = false;
        if (op == 0xC5 && pos < limit) {
            const std::uint8_t b1 = code[pos++];
            rexR = ((b1 >> 7) & 1) == 0;
            vvvv = (~b1 >> 3) & 0xF;
            vexL = (b1 >> 2) & 1;
            vexPP = b1 & 3;
            okVex = true;
        } else if (op == 0xC4 && pos + 1 < limit) {
            const std::uint8_t b1 = code[pos++];
            const std::uint8_t b2 = code[pos++];
            rexR = ((b1 >> 7) & 1) == 0;
            rexX = ((b1 >> 6) & 1) == 0;
            rexB = ((b1 >> 5) & 1) == 0;
            mapSelect = b1 & 0x1F;
            vexW = ((b2 >> 7) & 1) != 0;
            rexW = vexW;
            vvvv = (~b2 >> 3) & 0xF;
            vexL = (b2 >> 2) & 1;
            vexPP = b2 & 3;
            okVex = true;
        }
        if (okVex && pos < limit) {
            const std::uint8_t vop = code[pos++];
            const bool v66 = (vexPP == 1);
            const bool vF3 = (vexPP == 2);
            const bool vF2 = (vexPP == 3);
            const char* const* vecRegs = vexL ? kYmmReg : kXmmReg;
            const int vecBits = vexL ? 256 : 128;

            if (mapSelect == 1 && vop == 0x77) {
                out.mnemonic = vexL ? "vzeroall" : "vzeroupper";
                decoded = finish(pos);
            } else if (mapSelect == 1 && (vop == 0x10 || vop == 0x11 || vop == 0x28 || vop == 0x29 ||
                                          vop == 0x6F || vop == 0x7F)) {
                int mbits = vecBits;
                std::string mn = "vmov";
                if (vop == 0x10 || vop == 0x11) {
                    mn += SseSuffix(v66, vF2, vF3, mbits);
                    if (mbits == 128) mbits = vecBits;
                } else if (vop == 0x28 || vop == 0x29) {
                    mn += v66 ? "apd" : "aps";
                } else {
                    mn += v66 ? "dqa" : "dqu";
                }
                ModRmInfo m;
                if (decodeRmEx(mbits, m, !vexL, vexL)) {
                    out.mnemonic = mn;
                    const std::string reg = vecRegs[m.regField & 15];
                    const bool toMem = (vop == 0x11 || vop == 0x29 || vop == 0x7F);
                    if (!toMem && (vF2 || vF3) && m.isMem)
                        out.opStr = reg + ", " + m.rmStr;
                    else if (!toMem && (vF2 || vF3) && !m.isMem)
                        out.opStr = reg + ", " + std::string(vecRegs[vvvv & 15]) + ", " + m.rmStr;
                    else
                        out.opStr = toMem ? (m.rmStr + ", " + reg) : (reg + ", " + m.rmStr);
                    decoded = finish(pos);
                }
            } else if (mapSelect == 1 && (vop == 0x54 || vop == 0x55 || vop == 0x56 || vop == 0x57 ||
                                          vop == 0x58 || vop == 0x59 || vop == 0x5C || vop == 0x5D ||
                                          vop == 0x5E || vop == 0x5F || vop == 0xEF)) {
                int mbits = vecBits;
                std::string mn = "v";
                if (vop == 0xEF) mn += "pxor";
                else {
                    static const char* kBase[12] = {"and", "andn", "or", "xor", "add", "mul", "", "", "sub", "min", "div", "max"};
                    const int bi = (vop <= 0x57) ? (vop - 0x54) : (vop - 0x58 + 4);
                    mn += kBase[bi];
                    mn += SseSuffix(v66, vF2, vF3, mbits);
                    if (mbits == 128) mbits = vecBits;
                }
                ModRmInfo m;
                if (decodeRmEx(mbits, m, !vexL, vexL)) {
                    out.mnemonic = mn;
                    out.opStr = std::string(vecRegs[m.regField & 15]) + ", " +
                                std::string(vecRegs[vvvv & 15]) + ", " + m.rmStr;
                    decoded = finish(pos);
                }
            } else {
                ModRmInfo m;
                if (decodeRmEx(vecBits, m, !vexL, vexL)) {
                    if (mapSelect == 3 && pos < limit)
                        ++pos;
                    char mbuf[24]{};
                    _snprintf_s(mbuf, sizeof(mbuf), _TRUNCATE, "vex_m%u_%02X", mapSelect, vop);
                    out.mnemonic = mbuf;
                    out.opStr = std::string(vecRegs[m.regField & 15]) + ", " + m.rmStr;
                    decoded = finish(pos);
                }
            }
        }
    } else if (op != 0x0F) {
        // 1-byte opcodes
        if (op == 0x90 && !rexB) {
            out.mnemonic = pfxF3 ? "pause" : "nop";
            decoded = finish(pos);
        } else if (op >= 0x90 && op <= 0x97) {
            const int r = (op & 7) | (rexB ? 8 : 0);
            out.mnemonic = "xchg";
            out.opStr = std::string(RegName(0, opBits, hasRex)) + ", " + RegName(r, opBits, hasRex);
            decoded = finish(pos);
        } else if (op == 0xCC) {
            out.mnemonic = "int3";
            decoded = finish(pos);
        } else if (op == 0xC3) {
            out.mnemonic = "ret";
            out.isRet = true;
            decoded = finish(pos);
        } else if (op == 0xC2) {
            if (pos + 2 <= limit) {
                std::uint16_t imm = 0;
                std::memcpy(&imm, code + pos, 2);
                pos += 2;
                out.mnemonic = "ret";
                out.opStr = HexU64(imm);
                out.isRet = true;
                decoded = finish(pos);
            }
        } else if (op == 0x98) {
            out.mnemonic = rexW ? "cdqe" : (pfx66 ? "cbw" : "cwde");
            decoded = finish(pos);
        } else if (op == 0x99) {
            out.mnemonic = rexW ? "cqo" : (pfx66 ? "cwd" : "cdq");
            decoded = finish(pos);
        } else if (op >= 0x50 && op <= 0x5F) {
            const int r = (op & 7) | (rexB ? 8 : 0);
            out.mnemonic = (op < 0x58) ? "push" : "pop";
            out.opStr = RegName(r, pfx66 ? 16 : 64, true);
            decoded = finish(pos);
        } else if (op == 0x68 || op == 0x6A) {
            const std::size_t isz = (op == 0x6A) ? 1 : (pfx66 ? 2 : 4);
            if (pos + isz <= limit) {
                std::int64_t val = 0;
                if (isz == 1) val = static_cast<std::int8_t>(code[pos]);
                else if (isz == 2) { std::int16_t t; std::memcpy(&t, code + pos, 2); val = t; }
                else { std::int32_t t; std::memcpy(&t, code + pos, 4); val = t; }
                pos += isz;
                out.mnemonic = "push";
                out.opStr = HexU64(static_cast<std::uint64_t>(val));
                decoded = finish(pos);
            }
        } else if (op == 0xE8 || op == 0xE9) {
            if (pos + 4 <= limit) {
                out.mnemonic = (op == 0xE8) ? "call" : "jmp";
                out.isCall = (op == 0xE8);
                out.isJmp = (op == 0xE9);
                out.hasRipTarget = true;
                out.ripDispOffset = pos;
                out.ripDispSize = 4;
                pos += 4;
                decoded = finish(pos);
                if (decoded)
                    out.opStr = HexU64(out.target);
            }
        } else if (op == 0xEB || (op >= 0x70 && op <= 0x7F)) {
            if (pos + 1 <= limit) {
                out.mnemonic = (op == 0xEB) ? "jmp" : kJccNames[op & 0xF];
                out.isJmp = (op == 0xEB);
                out.isCondJmp = (op != 0xEB);
                out.hasRipTarget = true;
                out.ripDispOffset = pos;
                out.ripDispSize = 1;
                pos += 1;
                decoded = finish(pos);
                if (decoded)
                    out.opStr = HexU64(out.target);
            }
        } else if (op >= 0xB0 && op <= 0xBF) {
            const int r = (op & 7) | (rexB ? 8 : 0);
            const std::size_t isz = (op < 0xB8) ? 1 : (rexW ? 8 : (pfx66 ? 2 : 4));
            if (pos + isz <= limit) {
                std::uint64_t imm = 0;
                std::memcpy(&imm, code + pos, isz);
                pos += isz;
                out.mnemonic = "mov";
                out.opStr = std::string(RegName(r, (op < 0xB8) ? 8 : opBits, hasRex)) + ", " + HexU64(imm);
                decoded = finish(pos);
            }
        } else if (op == 0x8D) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                out.mnemonic = "lea";
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op >= 0x88 && op <= 0x8B) {
            const int bits = (op == 0x88 || op == 0x8A) ? 8 : opBits;
            const bool toReg = (op == 0x8A || op == 0x8B);
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                out.mnemonic = "mov";
                const std::string reg = RegName(m.regField, bits, hasRex);
                out.opStr = toReg ? (reg + ", " + m.rmStr) : (m.rmStr + ", " + reg);
                decoded = finish(pos);
            }
        } else if ((op & 0xC4) == 0x00 && (op & 7) <= 3) {
            // 00..3B ALU rm, r / r, rm
            static const char* const kAlu[8] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
            const int bits = (op & 1) ? opBits : 8;
            const bool toReg = (op & 2) != 0;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                out.mnemonic = kAlu[(op >> 3) & 7];
                const std::string reg = RegName(m.regField, bits, hasRex);
                out.opStr = toReg ? (reg + ", " + m.rmStr) : (m.rmStr + ", " + reg);
                decoded = finish(pos);
            }
        } else if ((op & 0xC0) == 0x00 && ((op & 7) == 4 || (op & 7) == 5)) {
            static const char* const kAlu[8] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
            const int bits = (op & 1) ? opBits : 8;
            const std::size_t isz = (bits == 8) ? 1 : (bits == 16 ? 2 : 4);
            if (pos + isz <= limit) {
                std::uint64_t imm = 0;
                std::memcpy(&imm, code + pos, isz);
                pos += isz;
                out.mnemonic = kAlu[(op >> 3) & 7];
                out.opStr = std::string(RegName(0, bits, hasRex)) + ", " + HexU64(imm);
                decoded = finish(pos);
            }
        } else if (op == 0x80 || op == 0x81 || op == 0x83) {
            static const char* const kAlu[8] = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
            const int bits = (op == 0x80) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                const std::size_t isz = (op == 0x80 || op == 0x83) ? 1 : (pfx66 ? 2 : 4);
                if (pos + isz <= limit) {
                    std::int64_t imm = 0;
                    if (isz == 1) imm = static_cast<std::int8_t>(code[pos]);
                    else if (isz == 2) { std::int16_t t; std::memcpy(&t, code + pos, 2); imm = t; }
                    else { std::int32_t t; std::memcpy(&t, code + pos, 4); imm = t; }
                    pos += isz;
                    out.mnemonic = kAlu[m.regField & 7];
                    out.opStr = m.rmStr + ", " + HexU64(static_cast<std::uint64_t>(imm));
                    decoded = finish(pos);
                }
            }
        } else if (op == 0x84 || op == 0x85) {
            const int bits = (op == 0x84) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                out.mnemonic = "test";
                out.opStr = m.rmStr + ", " + RegName(m.regField, bits, hasRex);
                decoded = finish(pos);
            }
        } else if (op == 0x86 || op == 0x87) {
            const int bits = (op == 0x86) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                out.mnemonic = "xchg";
                out.opStr = m.rmStr + ", " + RegName(m.regField, bits, hasRex);
                decoded = finish(pos);
            }
        } else if (op == 0xC6 || op == 0xC7) {
            const int bits = (op == 0xC6) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                const std::size_t isz = (op == 0xC6) ? 1 : (pfx66 ? 2 : 4);
                if (pos + isz <= limit) {
                    std::uint64_t imm = 0;
                    std::memcpy(&imm, code + pos, isz);
                    pos += isz;
                    out.mnemonic = "mov";
                    out.opStr = m.rmStr + ", " + HexU64(imm);
                    decoded = finish(pos);
                }
            }
        } else if (op == 0x63) {
            ModRmInfo m;
            if (decodeRm(32, m)) {
                out.mnemonic = rexW ? "movsxd" : "arpl";
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op == 0x69 || op == 0x6B) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                const std::size_t isz = (op == 0x6B) ? 1 : (pfx66 ? 2 : 4);
                if (pos + isz <= limit) {
                    std::int64_t imm = 0;
                    if (isz == 1) imm = static_cast<std::int8_t>(code[pos]);
                    else if (isz == 2) { std::int16_t t; std::memcpy(&t, code + pos, 2); imm = t; }
                    else { std::int32_t t; std::memcpy(&t, code + pos, 4); imm = t; }
                    pos += isz;
                    out.mnemonic = "imul";
                    out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr + ", " +
                                HexU64(static_cast<std::uint64_t>(imm));
                    decoded = finish(pos);
                }
            }
        } else if (op == 0xC0 || op == 0xC1 || op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) {
            static const char* const kSh[8] = {"rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"};
            const int bits = (op & 1) ? opBits : 8;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                std::string rhs = (op == 0xD2 || op == 0xD3) ? "cl" : "1";
                if (op == 0xC0 || op == 0xC1) {
                    if (pos + 1 > limit) return false;
                    rhs = HexU64(code[pos++]);
                }
                out.mnemonic = kSh[m.regField & 7];
                out.opStr = m.rmStr + ", " + rhs;
                decoded = finish(pos);
            }
        } else if (op == 0xF6 || op == 0xF7) {
            const int bits = (op == 0xF6) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                static const char* const kF6[8] = {"test", "test", "not", "neg", "mul", "imul", "div", "idiv"};
                const int sub = m.regField & 7;
                out.mnemonic = kF6[sub];
                if (sub <= 1) {
                    const std::size_t isz = (op == 0xF6) ? 1 : (pfx66 ? 2 : 4);
                    if (pos + isz <= limit) {
                        std::uint64_t imm = 0;
                        std::memcpy(&imm, code + pos, isz);
                        pos += isz;
                        out.opStr = m.rmStr + ", " + HexU64(imm);
                        decoded = finish(pos);
                    }
                } else {
                    out.opStr = m.rmStr;
                    decoded = finish(pos);
                }
            }
        } else if (op == 0xFE || op == 0xFF) {
            const int bits = (op == 0xFE) ? 8 : 64;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                const int sub = m.regField & 7;
                if (sub == 0) out.mnemonic = "inc";
                else if (sub == 1) out.mnemonic = "dec";
                else if (sub == 2 || sub == 3) { out.mnemonic = "call"; out.isCall = true; }
                else if (sub == 4 || sub == 5) { out.mnemonic = "jmp"; out.isJmp = true; }
                else if (sub == 6) out.mnemonic = "push";
                else out.mnemonic = "ff_op";
                out.opStr = m.rmStr;
                decoded = finish(pos);
            }
        } else if (op == 0xA8 || op == 0xA9) {
            const int bits = (op == 0xA8) ? 8 : opBits;
            const std::size_t isz = (op == 0xA8) ? 1 : (pfx66 ? 2 : 4);
            if (pos + isz <= limit) {
                std::uint64_t imm = 0;
                std::memcpy(&imm, code + pos, isz);
                pos += isz;
                out.mnemonic = "test";
                out.opStr = std::string(RegName(0, bits, hasRex)) + ", " + HexU64(imm);
                decoded = finish(pos);
            }
        } else if (op >= 0xA0 && op <= 0xA3) {
            const std::size_t msz = pfx67 ? 4 : 8;
            if (pos + msz <= limit) {
                std::uint64_t moffs = 0;
                std::memcpy(&moffs, code + pos, msz);
                pos += msz;
                out.mnemonic = "mov";
                const int bits = (op & 1) ? opBits : 8;
                const std::string acc = RegName(0, bits, hasRex);
                const std::string mem = std::string(SizePrefix(bits)) + "[" + HexU64(moffs) + "]";
                out.opStr = (op <= 0xA1) ? (acc + ", " + mem) : (mem + ", " + acc);
                decoded = finish(pos);
            }
        } else if (op == 0xA4 || op == 0xA5 || op == 0xA6 || op == 0xA7 ||
                   op == 0xAA || op == 0xAB || op == 0xAC || op == 0xAD || op == 0xAE || op == 0xAF) {
            const char* szSfx = (op & 1) ? (rexW ? "q" : (pfx66 ? "w" : "d")) : "b";
            std::string base;
            const std::uint8_t k = op & 0xFE;
            if (k == 0xA4) base = "movs";
            else if (k == 0xA6) base = "cmps";
            else if (k == 0xAA) base = "stos";
            else if (k == 0xAC) base = "lods";
            else base = "scas";
            std::string pfx;
            if (pfxF3) pfx = (k == 0xA6 || k == 0xAE) ? "repe " : "rep ";
            else if (pfxF2) pfx = "repne ";
            out.mnemonic = pfx + base + szSfx;
            decoded = finish(pos);
        } else if (op == 0xC8) {
            if (pos + 3 <= limit) {
                std::uint16_t sz = 0;
                std::memcpy(&sz, code + pos, 2);
                std::uint8_t lvl = code[pos + 2];
                pos += 3;
                out.mnemonic = "enter";
                out.opStr = HexU64(sz) + ", " + HexU64(lvl);
                decoded = finish(pos);
            }
        } else if (op == 0xC9) {
            out.mnemonic = "leave";
            decoded = finish(pos);
        } else if (op >= 0xD8 && op <= 0xDF) {
            ModRmInfo m;
            if (decodeRm(32, m)) {
                out.mnemonic = "fpu";
                out.opStr = m.rmStr;
                decoded = finish(pos);
            }
        } else if (op >= 0xE0 && op <= 0xE3) {
            if (pos + 1 <= limit) {
                static const char* const kLoop[4] = {"loopne", "loope", "loop", "jrcxz"};
                out.mnemonic = (op == 0xE3 && pfx67) ? "jecxz" : kLoop[op & 3];
                out.isCondJmp = true;
                out.hasRipTarget = true;
                out.ripDispOffset = pos;
                out.ripDispSize = 1;
                pos += 1;
                decoded = finish(pos);
                if (decoded)
                    out.opStr = HexU64(out.target);
            }
        } else if (op == 0xF4) { out.mnemonic = "hlt"; decoded = finish(pos); }
        else if (op == 0xF5) { out.mnemonic = "cmc"; decoded = finish(pos); }
        else if (op == 0xF8) { out.mnemonic = "clc"; decoded = finish(pos); }
        else if (op == 0xF9) { out.mnemonic = "stc"; decoded = finish(pos); }
        else if (op == 0xFA) { out.mnemonic = "cli"; decoded = finish(pos); }
        else if (op == 0xFB) { out.mnemonic = "sti"; decoded = finish(pos); }
        else if (op == 0xFC) { out.mnemonic = "cld"; decoded = finish(pos); }
        else if (op == 0xFD) { out.mnemonic = "std"; decoded = finish(pos); }

        if (decoded && pfxLock) {
            if (op <= 0x3B || op == 0x80 || op == 0x81 || op == 0x83 ||
                op == 0x86 || op == 0x87 || op == 0xF6 || op == 0xF7 ||
                op == 0xFE || op == 0xFF) {
                applyLock();
            }
        }
    } else if (pos < limit) {
        // 0x0F two-byte / three-byte opcodes
        const std::uint8_t op2 = code[pos++];
        if (op2 == 0x05) {
            out.mnemonic = "syscall";
            decoded = finish(pos);
        } else if (op2 == 0x0B) {
            out.mnemonic = "ud2";
            decoded = finish(pos);
        } else if (op2 == 0x31) {
            out.mnemonic = "rdtsc";
            decoded = finish(pos);
        } else if (op2 == 0x1F) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                out.mnemonic = "nop";
                out.opStr = m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 >= 0x80 && op2 <= 0x8F) {
            if (pos + 4 <= limit) {
                out.mnemonic = kJccNames[op2 & 0xF];
                out.isCondJmp = true;
                out.hasRipTarget = true;
                out.ripDispOffset = pos;
                out.ripDispSize = 4;
                pos += 4;
                decoded = finish(pos);
                if (decoded)
                    out.opStr = HexU64(out.target);
            }
        } else if (op2 >= 0x90 && op2 <= 0x9F) {
            ModRmInfo m;
            if (decodeRm(8, m)) {
                out.mnemonic = kSetccNames[op2 & 0xF];
                out.opStr = m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 >= 0x40 && op2 <= 0x4F) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                out.mnemonic = kCmovccNames[op2 & 0xF];
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF) {
            const int srcBits = (op2 == 0xB6 || op2 == 0xBE) ? 8 : 16;
            ModRmInfo m;
            if (decodeRm(srcBits, m)) {
                out.mnemonic = (op2 == 0xB6 || op2 == 0xB7) ? "movzx" : "movsx";
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0xAF) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                out.mnemonic = "imul";
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 >= 0xC8 && op2 <= 0xCF) {
            out.mnemonic = "bswap";
            out.opStr = RegName((op2 & 7) | (rexB ? 8 : 0), rexW ? 64 : 32, true);
            decoded = finish(pos);
        } else if (op2 == 0x10 || op2 == 0x11) {
            int mbits = 128;
            const char* sfx = SseSuffix(pfx66, pfxF2, pfxF3, mbits);
            ModRmInfo m;
            if (decodeRmEx(mbits, m, true, false)) {
                out.mnemonic = std::string("movu") + sfx;
                if (pfxF3) out.mnemonic = "movss";
                else if (pfxF2) out.mnemonic = "movsd";
                const std::string reg = kXmmReg[m.regField & 15];
                out.opStr = (op2 == 0x10) ? (reg + ", " + m.rmStr) : (m.rmStr + ", " + reg);
                decoded = finish(pos);
            }
        } else if (op2 >= 0x12 && op2 <= 0x17) {
            static const char* const k12[6] = {"movlps", "movlps", "unpcklps", "unpckhps", "movhps", "movhps"};
            static const char* const k12d[6] = {"movlpd", "movlpd", "unpcklpd", "unpckhpd", "movhpd", "movhpd"};
            const int mbits = (op2 == 0x14 || op2 == 0x15) ? 128 : 64;
            ModRmInfo m;
            if (decodeRmEx(mbits, m, true, false)) {
                if (op2 == 0x12 && pfxF3) out.mnemonic = "movsldup";
                else if (op2 == 0x12 && pfxF2) out.mnemonic = "movddup";
                else if (op2 == 0x16 && pfxF3) out.mnemonic = "movshdup";
                else out.mnemonic = pfx66 ? k12d[op2 - 0x12] : k12[op2 - 0x12];
                const std::string reg = kXmmReg[m.regField & 15];
                const bool toMem = (op2 == 0x13 || op2 == 0x17);
                out.opStr = toMem ? (m.rmStr + ", " + reg) : (reg + ", " + m.rmStr);
                decoded = finish(pos);
            }
        } else if (op2 == 0x28 || op2 == 0x29 || op2 == 0x2B) {
            ModRmInfo m;
            if (decodeRmEx(128, m, true, false)) {
                if (op2 == 0x2B) out.mnemonic = pfx66 ? "movntpd" : "movntps";
                else out.mnemonic = pfx66 ? "movapd" : "movaps";
                const std::string reg = kXmmReg[m.regField & 15];
                const bool toMem = (op2 == 0x29 || op2 == 0x2B);
                out.opStr = toMem ? (m.rmStr + ", " + reg) : (reg + ", " + m.rmStr);
                decoded = finish(pos);
            }
        } else if (op2 == 0x2A) {
            const int srcBits = rexW ? 64 : 32;
            ModRmInfo m;
            if (decodeRmEx(srcBits, m, false, false)) {
                out.mnemonic = pfxF3 ? "cvtsi2ss" : (pfxF2 ? "cvtsi2sd" : (pfx66 ? "cvtpi2pd" : "cvtpi2ps"));
                out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0x2C || op2 == 0x2D) {
            const int dstBits = rexW ? 64 : 32;
            const int srcBits = pfxF3 ? 32 : 64;
            ModRmInfo m;
            if (decodeRmEx(srcBits, m, true, false)) {
                if (op2 == 0x2C)
                    out.mnemonic = pfxF3 ? "cvttss2si" : (pfxF2 ? "cvttsd2si" : (pfx66 ? "cvttpd2pi" : "cvttps2pi"));
                else
                    out.mnemonic = pfxF3 ? "cvtss2si" : (pfxF2 ? "cvtsd2si" : (pfx66 ? "cvtpd2pi" : "cvtps2pi"));
                out.opStr = std::string(RegName(m.regField, dstBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0x2E || op2 == 0x2F) {
            const int mbits = pfx66 ? 64 : 32;
            ModRmInfo m;
            if (decodeRmEx(mbits, m, true, false)) {
                out.mnemonic = (op2 == 0x2E) ? (pfx66 ? "ucomisd" : "ucomiss") : (pfx66 ? "comisd" : "comiss");
                out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0x50) {
            ModRmInfo m;
            if (decodeRmEx(128, m, true, false)) {
                out.mnemonic = pfx66 ? "movmskpd" : "movmskps";
                out.opStr = std::string(RegName(m.regField, 32, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 >= 0x51 && op2 <= 0x5F) {
            int mbits = 128;
            const char* sfx = SseSuffix(pfx66, pfxF2, pfxF3, mbits);
            ModRmInfo m;
            if (decodeRmEx(mbits, m, true, false)) {
                if (op2 == 0x51) out.mnemonic = std::string("sqrt") + sfx;
                else if (op2 == 0x52) out.mnemonic = std::string("rsqrt") + sfx;
                else if (op2 == 0x53) out.mnemonic = std::string("rcp") + sfx;
                else if (op2 == 0x54) out.mnemonic = pfx66 ? "andpd" : "andps";
                else if (op2 == 0x55) out.mnemonic = pfx66 ? "andnpd" : "andnps";
                else if (op2 == 0x56) out.mnemonic = pfx66 ? "orpd" : "orps";
                else if (op2 == 0x57) out.mnemonic = pfx66 ? "xorpd" : "xorps";
                else if (op2 == 0x58) out.mnemonic = std::string("add") + sfx;
                else if (op2 == 0x59) out.mnemonic = std::string("mul") + sfx;
                else if (op2 == 0x5A) out.mnemonic = pfxF3 ? "cvtss2sd" : (pfxF2 ? "cvtsd2ss" : (pfx66 ? "cvtpd2ps" : "cvtps2pd"));
                else if (op2 == 0x5B) out.mnemonic = pfxF3 ? "cvttps2dq" : (pfx66 ? "cvtps2dq" : "cvtdq2ps");
                else if (op2 == 0x5C) out.mnemonic = std::string("sub") + sfx;
                else if (op2 == 0x5D) out.mnemonic = std::string("min") + sfx;
                else if (op2 == 0x5E) out.mnemonic = std::string("div") + sfx;
                else out.mnemonic = std::string("max") + sfx;
                out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0x6E || op2 == 0x7E) {
            const int gbits = rexW ? 64 : 32;
            if (op2 == 0x7E && pfxF3) {
                ModRmInfo m;
                if (decodeRmEx(64, m, true, false)) {
                    out.mnemonic = "movq";
                    out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr;
                    decoded = finish(pos);
                }
            } else {
                ModRmInfo m;
                if (decodeRmEx(gbits, m, false, false)) {
                    out.mnemonic = rexW ? "movq" : "movd";
                    const std::string xreg = kXmmReg[m.regField & 15];
                    out.opStr = (op2 == 0x6E) ? (xreg + ", " + m.rmStr) : (m.rmStr + ", " + xreg);
                    decoded = finish(pos);
                }
            }
        } else if (op2 == 0x6F || op2 == 0x7F) {
            ModRmInfo m;
            if (decodeRmEx(128, m, true, false)) {
                out.mnemonic = pfxF3 ? "movdqu" : (pfx66 ? "movdqa" : "movq");
                const std::string xreg = kXmmReg[m.regField & 15];
                out.opStr = (op2 == 0x6F) ? (xreg + ", " + m.rmStr) : (m.rmStr + ", " + xreg);
                decoded = finish(pos);
            }
        } else if (op2 == 0xD6) {
            ModRmInfo m;
            if (decodeRmEx(64, m, true, false)) {
                out.mnemonic = pfx66 ? "movq" : (pfxF3 ? "movq2dq" : "movdq2q");
                out.opStr = m.rmStr + ", " + std::string(kXmmReg[m.regField & 15]);
                decoded = finish(pos);
            }
        } else if (op2 == 0x70 || op2 == 0xC2 || op2 == 0xC6) {
            int mbits = 128;
            const char* sfx = SseSuffix(pfx66, pfxF2, pfxF3, mbits);
            ModRmInfo m;
            if (decodeRmEx((op2 == 0xC2) ? mbits : 128, m, true, false) && pos < limit) {
                const std::uint8_t imm8 = code[pos++];
                if (op2 == 0x70) out.mnemonic = pfx66 ? "pshufd" : (pfxF3 ? "pshufhw" : (pfxF2 ? "pshuflw" : "pshufw"));
                else if (op2 == 0xC2) out.mnemonic = std::string("cmp") + sfx;
                else out.mnemonic = pfx66 ? "shufpd" : "shufps";
                out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr + ", " + HexU64(imm8);
                decoded = finish(pos);
            }
        } else if (op2 >= 0x71 && op2 <= 0x73) {
            ModRmInfo m;
            if (decodeRmEx(128, m, true, false) && pos < limit) {
                const std::uint8_t imm8 = code[pos++];
                const int sub = m.regField & 7;
                const char* sz = (op2 == 0x71) ? "w" : (op2 == 0x72 ? "d" : "q");
                const char* sh = (sub == 2) ? "psrl" : (sub == 4 ? "psra" : (sub == 6 ? "psll" : "ps_op"));
                out.mnemonic = std::string(sh) + sz;
                out.opStr = m.rmStr + ", " + HexU64(imm8);
                decoded = finish(pos);
            }
        } else if (op2 >= 0x74 && op2 <= 0x76) {
            static const char* const kPcmp[3] = {"pcmpeqb", "pcmpeqw", "pcmpeqd"};
            ModRmInfo m;
            if (decodeRmEx(128, m, true, false)) {
                out.mnemonic = kPcmp[op2 - 0x74];
                out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0xA3 || op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB) {
            const char* mn = (op2 == 0xA3) ? "bt" : (op2 == 0xAB ? "bts" : (op2 == 0xB3 ? "btr" : "btc"));
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                out.mnemonic = mn;
                out.opStr = m.rmStr + ", " + RegName(m.regField, opBits, hasRex);
                applyLock();
                decoded = finish(pos);
            }
        } else if (op2 == 0xBA) {
            ModRmInfo m;
            if (decodeRm(opBits, m) && pos < limit) {
                const std::uint8_t imm8 = code[pos++];
                static const char* const kBt[4] = {"bt", "bts", "btr", "btc"};
                const int sub = m.regField & 7;
                out.mnemonic = (sub >= 4) ? kBt[sub - 4] : "bt_op";
                out.opStr = m.rmStr + ", " + HexU64(imm8);
                applyLock();
                decoded = finish(pos);
            }
        } else if (op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAC || op2 == 0xAD) {
            const bool isLeft = (op2 == 0xA4 || op2 == 0xA5);
            const bool isImm = (op2 == 0xA4 || op2 == 0xAC);
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                if (isImm && pos >= limit) {
                    decoded = false;
                } else {
                    std::string cnt = isImm ? HexU64(code[pos++]) : std::string("cl");
                    out.mnemonic = isLeft ? "shld" : "shrd";
                    out.opStr = m.rmStr + ", " + RegName(m.regField, opBits, hasRex) + ", " + cnt;
                    decoded = finish(pos);
                }
            }
        } else if (op2 == 0xB0 || op2 == 0xB1) {
            const int bits = (op2 == 0xB0) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                out.mnemonic = "cmpxchg";
                out.opStr = m.rmStr + ", " + RegName(m.regField, bits, hasRex);
                applyLock();
                decoded = finish(pos);
            }
        } else if (op2 == 0xB8 && pfxF3) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                out.mnemonic = "popcnt";
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0xBC || op2 == 0xBD) {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                if (pfxF3) out.mnemonic = (op2 == 0xBC) ? "tzcnt" : "lzcnt";
                else out.mnemonic = (op2 == 0xBC) ? "bsf" : "bsr";
                out.opStr = std::string(RegName(m.regField, opBits, hasRex)) + ", " + m.rmStr;
                decoded = finish(pos);
            }
        } else if (op2 == 0xC0 || op2 == 0xC1) {
            const int bits = (op2 == 0xC0) ? 8 : opBits;
            ModRmInfo m;
            if (decodeRm(bits, m)) {
                out.mnemonic = "xadd";
                out.opStr = m.rmStr + ", " + RegName(m.regField, bits, hasRex);
                applyLock();
                decoded = finish(pos);
            }
        } else if (op2 == 0xC7) {
            ModRmInfo m;
            if (decodeRm(rexW ? 64 : 32, m)) {
                const int sub = m.regField & 7;
                if (sub == 1 && !m.isMem) out.mnemonic = "cmpxchg";
                else if (sub == 1) out.mnemonic = rexW ? "cmpxchg16b" : "cmpxchg8b";
                else if (sub == 6 && !m.isMem) out.mnemonic = "rdrand";
                else if (sub == 7 && !m.isMem) out.mnemonic = "rdseed";
                else out.mnemonic = "op_0f_c7";
                out.opStr = m.rmStr;
                applyLock();
                decoded = finish(pos);
            }
        } else if (op2 == 0x38 && pos < limit) {
            const std::uint8_t op3 = code[pos++];
            if (op3 == 0xF0 || op3 == 0xF1) {
                const int mbits = pfxF2 ? opBits : (pfx66 ? 16 : (rexW ? 64 : 32));
                ModRmInfo m;
                if (decodeRm(mbits, m)) {
                    out.mnemonic = pfxF2 ? "crc32" : "movbe";
                    const std::string reg = RegName(m.regField, (pfxF2 && rexW) ? 64 : (pfxF2 ? 32 : mbits), hasRex);
                    out.opStr = (op3 == 0xF1 && !pfxF2) ? (m.rmStr + ", " + reg) : (reg + ", " + m.rmStr);
                    decoded = finish(pos);
                }
            } else {
                ModRmInfo m;
                if (decodeRmEx(128, m, true, false)) {
                    if (op3 == 0x00) out.mnemonic = "pshufb";
                    else if (op3 == 0x17) out.mnemonic = "ptest";
                    else if (op3 == 0x40) out.mnemonic = "pmulld";
                    else if (op3 == 0xDC) out.mnemonic = "aesenc";
                    else if (op3 == 0xDD) out.mnemonic = "aesenclast";
                    else if (op3 == 0xDE) out.mnemonic = "aesdec";
                    else if (op3 == 0xDF) out.mnemonic = "aesdeclast";
                    else {
                        char mbuf[20]{};
                        _snprintf_s(mbuf, sizeof(mbuf), _TRUNCATE, "op_0f38_%02X", op3);
                        out.mnemonic = mbuf;
                    }
                    out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr;
                    decoded = finish(pos);
                }
            }
        } else if (op2 == 0x3A && pos < limit) {
            const std::uint8_t op3 = code[pos++];
            const bool isGpr = (op3 == 0x14 || op3 == 0x16 || op3 == 0x20 || op3 == 0x22);
            ModRmInfo m;
            if (decodeRmEx(isGpr ? (rexW ? 64 : 32) : 128, m, !isGpr, false) && pos < limit) {
                const std::uint8_t imm8 = code[pos++];
                if (op3 == 0x08) out.mnemonic = "roundps";
                else if (op3 == 0x09) out.mnemonic = "roundpd";
                else if (op3 == 0x0A) out.mnemonic = "roundss";
                else if (op3 == 0x0B) out.mnemonic = "roundsd";
                else if (op3 == 0x0F) out.mnemonic = "palignr";
                else if (op3 == 0x14) out.mnemonic = "pextrb";
                else if (op3 == 0x16) out.mnemonic = rexW ? "pextrq" : "pextrd";
                else if (op3 == 0x20) out.mnemonic = "pinsrb";
                else if (op3 == 0x22) out.mnemonic = rexW ? "pinsrq" : "pinsrd";
                else {
                    char mbuf[20]{};
                    _snprintf_s(mbuf, sizeof(mbuf), _TRUNCATE, "op_0f3a_%02X", op3);
                    out.mnemonic = mbuf;
                }
                if (op3 == 0x14 || op3 == 0x16)
                    out.opStr = m.rmStr + ", " + std::string(kXmmReg[m.regField & 15]) + ", " + HexU64(imm8);
                else
                    out.opStr = std::string(kXmmReg[m.regField & 15]) + ", " + m.rmStr + ", " + HexU64(imm8);
                decoded = finish(pos);
            }
        } else if (op2 >= 0xD0) {
            ModRmInfo m;
            if (decodeRmEx(128, m, true, false)) {
                const char* mn = nullptr;
                switch (op2) {
                case 0xD1: mn = "psrlw"; break;
                case 0xD2: mn = "psrld"; break;
                case 0xD3: mn = "psrlq"; break;
                case 0xD4: mn = "paddq"; break;
                case 0xD5: mn = "pmullw"; break;
                case 0xD8: mn = "psubusb"; break;
                case 0xD9: mn = "psubusw"; break;
                case 0xDA: mn = "pminub"; break;
                case 0xDB: mn = "pand"; break;
                case 0xDC: mn = "paddusb"; break;
                case 0xDD: mn = "paddusw"; break;
                case 0xDE: mn = "pmaxub"; break;
                case 0xDF: mn = "pandn"; break;
                case 0xE1: mn = "psraw"; break;
                case 0xE2: mn = "psrad"; break;
                case 0xE6: mn = pfxF2 ? "cvtpd2dq" : (pfxF3 ? "cvtdq2pd" : "cvttpd2dq"); break;
                case 0xE7: mn = pfx66 ? "movntdq" : "movntq"; break;
                case 0xE8: mn = "psubsb"; break;
                case 0xE9: mn = "psubsw"; break;
                case 0xEA: mn = "pminsw"; break;
                case 0xEB: mn = "por"; break;
                case 0xEC: mn = "paddsb"; break;
                case 0xED: mn = "paddsw"; break;
                case 0xEE: mn = "pmaxsw"; break;
                case 0xEF: mn = "pxor"; break;
                case 0xF1: mn = "psllw"; break;
                case 0xF2: mn = "pslld"; break;
                case 0xF3: mn = "psllq"; break;
                case 0xF4: mn = "pmuludq"; break;
                case 0xF5: mn = "pmaddwd"; break;
                case 0xF8: mn = "psubb"; break;
                case 0xF9: mn = "psubw"; break;
                case 0xFA: mn = "psubd"; break;
                case 0xFB: mn = "psubq"; break;
                case 0xFC: mn = "paddb"; break;
                case 0xFD: mn = "paddw"; break;
                case 0xFE: mn = "paddd"; break;
                default: break;
                }
                if (mn) {
                    out.mnemonic = mn;
                } else {
                    char mbuf[16]{};
                    _snprintf_s(mbuf, sizeof(mbuf), _TRUNCATE, "op_0f_%02X", op2);
                    out.mnemonic = mbuf;
                }
                const std::string xreg = kXmmReg[m.regField & 15];
                out.opStr = (op2 == 0xE7) ? (m.rmStr + ", " + xreg) : (xreg + ", " + m.rmStr);
                decoded = finish(pos);
            }
        } else {
            ModRmInfo m;
            if (decodeRm(opBits, m)) {
                char mbuf[16]{};
                _snprintf_s(mbuf, sizeof(mbuf), _TRUNCATE, "op_0f_%02X", op2);
                out.mnemonic = mbuf;
                out.opStr = m.rmStr;
                decoded = finish(pos);
            }
        }
    }

    if (!decoded) {
        out.length = 1;
        out.bytes[0] = code[0];
        char dbBuf[16]{};
        _snprintf_s(dbBuf, sizeof(dbBuf), _TRUNCATE, "0x%02X", code[0]);
        out.mnemonic = "db";
        out.opStr = dbBuf;
        return true;
    }
    return true;
}

std::size_t X64_GetInstructionLength(std::uintptr_t addr) {
    std::uint8_t buf[15]{};
    if (!Mem_SafeRead(addr, buf, 1))
        return 0;
    std::size_t avail = 1;
    while (avail < 15 && Mem_SafeRead(addr + avail, buf + avail, 1))
        ++avail;
    X64Insn insn;
    if (!X64_Decode(addr, buf, avail, insn))
        return 0;
    return insn.length;
}

// --- Compact x64 Assembler & AutoAssemble ---
namespace {

std::string LowerTrim(std::string s) {
    std::size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    std::size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    s = s.substr(b, e - b);
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

int ParseReg64(const std::string& s) {
    std::string t = LowerTrim(s);
    for (int i = 0; i < 16; ++i) {
        if (t == kReg64[i])
            return i;
    }
    return -1;
}

int ParseReg32(const std::string& s) {
    std::string t = LowerTrim(s);
    for (int i = 0; i < 16; ++i) {
        if (t == kReg32[i])
            return i;
    }
    return -1;
}

bool ParseIntToken(const std::string& s, const std::map<std::string, std::uintptr_t>& syms, std::int64_t& out) {
    std::string t = LowerTrim(s);
    if (t.empty())
        return false;
    auto it = syms.find(t);
    if (it != syms.end()) {
        out = static_cast<std::int64_t>(it->second);
        return true;
    }
    bool neg = false;
    if (t[0] == '-') {
        neg = true;
        t = t.substr(1);
    }
    int base = 16;
    if (t.size() >= 2 && t[0] == '0' && t[1] == 'x')
        t = t.substr(2);
    else if (t[0] == '#') {
        base = 10;
        t = t.substr(1);
    }
    char* end = nullptr;
    unsigned long long u = std::strtoull(t.c_str(), &end, base);
    if (!end || *end != '\0')
        return false;
    out = neg ? -static_cast<std::int64_t>(u) : static_cast<std::int64_t>(u);
    return true;
}

bool AssembleLinePass(const std::string& rawLine, std::uintptr_t pc,
                      const std::map<std::string, std::uintptr_t>& syms,
                      std::vector<std::uint8_t>& out, bool allowUnresolved, std::string& err) {
    std::string line = rawLine;
    const std::size_t cmt1 = line.find("//");
    const std::size_t cmt2 = line.find(';');
    std::size_t cmt = std::min(cmt1, cmt2);
    if (cmt != std::string::npos)
        line = line.substr(0, cmt);
    line = LowerTrim(line);
    if (line.empty())
        return true;

    std::size_t sp = 0;
    while (sp < line.size() && !std::isspace(static_cast<unsigned char>(line[sp])))
        ++sp;
    const std::string mnem = line.substr(0, sp);
    const std::string rest = (sp < line.size()) ? LowerTrim(line.substr(sp + 1)) : std::string();

    auto emit = [&](std::initializer_list<std::uint8_t> bs) {
        out.insert(out.end(), bs.begin(), bs.end());
    };
    auto emit32 = [&](std::uint32_t v) {
        const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
        out.insert(out.end(), p, p + 4);
    };
    auto emit64 = [&](std::uint64_t v) {
        const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
        out.insert(out.end(), p, p + 8);
    };

    if (mnem == "nop") { emit({0x90}); return true; }
    if (mnem == "ret") {
        if (rest.empty()) { emit({0xC3}); return true; }
        std::int64_t v = 0;
        if (!ParseIntToken(rest, syms, v)) { err = "bad ret imm"; return false; }
        emit({0xC2, static_cast<std::uint8_t>(v & 0xFF), static_cast<std::uint8_t>((v >> 8) & 0xFF)});
        return true;
    }
    if (mnem == "int3") { emit({0xCC}); return true; }
    if (mnem == "push" || mnem == "pop") {
        const int r = ParseReg64(rest);
        if (r < 0) { err = "bad register in push/pop"; return false; }
        if (r >= 8) out.push_back(0x41);
        out.push_back(static_cast<std::uint8_t>((mnem == "push" ? 0x50 : 0x58) + (r & 7)));
        return true;
    }
    if (mnem == "db") {
        std::istringstream iss(rest);
        std::string tok;
        while (iss >> tok) {
            if (!tok.empty() && tok.back() == ',') tok.pop_back();
            std::int64_t v = 0;
            if (!ParseIntToken(tok, syms, v)) { err = "bad db byte"; return false; }
            out.push_back(static_cast<std::uint8_t>(v & 0xFF));
        }
        return true;
    }
    if (mnem == "dq") {
        std::int64_t v = 0;
        if (!ParseIntToken(rest, syms, v)) {
            if (!allowUnresolved) { err = "unresolved dq"; return false; }
        }
        emit64(static_cast<std::uint64_t>(v));
        return true;
    }
    if (mnem == "jmp" || mnem == "call") {
        const int r = ParseReg64(rest);
        if (r >= 0) {
            if (r >= 8) out.push_back(0x41);
            emit({0xFF, static_cast<std::uint8_t>((mnem == "call" ? 0xD0 : 0xE0) + (r & 7))});
            return true;
        }
        std::int64_t target = 0;
        if (!ParseIntToken(rest, syms, target)) {
            if (!allowUnresolved) { err = "unresolved jmp/call target"; return false; }
            emit({static_cast<std::uint8_t>(mnem == "call" ? 0xE8 : 0xE9)});
            emit32(0);
            return true;
        }
        const std::int64_t rel = target - static_cast<std::int64_t>(pc + 5);
        if (rel >= INT32_MIN && rel <= INT32_MAX) {
            emit({static_cast<std::uint8_t>(mnem == "call" ? 0xE8 : 0xE9)});
            emit32(static_cast<std::uint32_t>(static_cast<std::int32_t>(rel)));
        } else {
            // FF 25 00000000 <qword> (or FF 15 02000000 EB 08 <qword> for call)
            if (mnem == "jmp") {
                emit({0xFF, 0x25, 0x00, 0x00, 0x00, 0x00});
                emit64(static_cast<std::uint64_t>(target));
            } else {
                emit({0xFF, 0x15, 0x02, 0x00, 0x00, 0x00, 0xEB, 0x08});
                emit64(static_cast<std::uint64_t>(target));
            }
        }
        return true;
    }

    for (int i = 0; i < 16; ++i) {
        if (mnem == kJccNames[i]) {
            std::int64_t target = 0;
            if (!ParseIntToken(rest, syms, target)) {
                if (!allowUnresolved) { err = "unresolved jcc"; return false; }
                emit({0x0F, static_cast<std::uint8_t>(0x80 + i)});
                emit32(0);
                return true;
            }
            const std::int64_t rel = target - static_cast<std::int64_t>(pc + 6);
            emit({0x0F, static_cast<std::uint8_t>(0x80 + i)});
            emit32(static_cast<std::uint32_t>(static_cast<std::int32_t>(rel)));
            return true;
        }
    }

    const std::size_t comma = rest.find(',');
    if (comma != std::string::npos) {
        const std::string lhs = LowerTrim(rest.substr(0, comma));
        const std::string rhs = LowerTrim(rest.substr(comma + 1));

        if (mnem == "mov") {
            const int r64d = ParseReg64(lhs);
            const int r64s = ParseReg64(rhs);
            const int r32d = ParseReg32(lhs);
            const int r32s = ParseReg32(rhs);
            if (r64d >= 0 && r64s >= 0) {
                std::uint8_t rex = 0x48;
                if (r64s >= 8) rex |= 4;
                if (r64d >= 8) rex |= 1;
                emit({rex, 0x89, static_cast<std::uint8_t>(0xC0 | ((r64s & 7) << 3) | (r64d & 7))});
                return true;
            }
            if (r32d >= 0 && r32s >= 0) {
                std::uint8_t rex = 0x40;
                if (r32s >= 8) rex |= 4;
                if (r32d >= 8) rex |= 1;
                if (rex != 0x40) out.push_back(rex);
                emit({0x89, static_cast<std::uint8_t>(0xC0 | ((r32s & 7) << 3) | (r32d & 7))});
                return true;
            }
            if (r64d >= 0) {
                std::int64_t imm = 0;
                if (!ParseIntToken(rhs, syms, imm)) {
                    if (!allowUnresolved) { err = "unresolved mov imm64"; return false; }
                }
                std::uint8_t rex = 0x48 | (r64d >= 8 ? 1 : 0);
                emit({rex, static_cast<std::uint8_t>(0xB8 + (r64d & 7))});
                emit64(static_cast<std::uint64_t>(imm));
                return true;
            }
            if (r32d >= 0) {
                std::int64_t imm = 0;
                if (!ParseIntToken(rhs, syms, imm)) { err = "bad mov r32 imm"; return false; }
                if (r32d >= 8) out.push_back(0x41);
                out.push_back(static_cast<std::uint8_t>(0xB8 + (r32d & 7)));
                emit32(static_cast<std::uint32_t>(static_cast<std::int32_t>(imm)));
                return true;
            }
        }

        static const char* const kAluNames[6] = {"add", "or", "and", "sub", "xor", "cmp"};
        static const int kAluIdx[6] = {0, 1, 4, 5, 6, 7};
        for (int ai = 0; ai < 6; ++ai) {
            if (mnem == kAluNames[ai]) {
                const int r64d = ParseReg64(lhs);
                const int r64s = ParseReg64(rhs);
                if (r64d >= 0 && r64s >= 0) {
                    std::uint8_t rex = 0x48 | (r64s >= 8 ? 4 : 0) | (r64d >= 8 ? 1 : 0);
                    const std::uint8_t opcode = static_cast<std::uint8_t>((kAluIdx[ai] << 3) | 1);
                    emit({rex, opcode, static_cast<std::uint8_t>(0xC0 | ((r64s & 7) << 3) | (r64d & 7))});
                    return true;
                }
                if (r64d >= 0) {
                    std::int64_t imm = 0;
                    if (!ParseIntToken(rhs, syms, imm)) { err = "bad alu imm"; return false; }
                    std::uint8_t rex = 0x48 | (r64d >= 8 ? 1 : 0);
                    if (imm >= -128 && imm <= 127) {
                        emit({rex, 0x83, static_cast<std::uint8_t>(0xC0 | (kAluIdx[ai] << 3) | (r64d & 7)),
                              static_cast<std::uint8_t>(imm & 0xFF)});
                    } else {
                        emit({rex, 0x81, static_cast<std::uint8_t>(0xC0 | (kAluIdx[ai] << 3) | (r64d & 7))});
                        emit32(static_cast<std::uint32_t>(static_cast<std::int32_t>(imm)));
                    }
                    return true;
                }
            }
        }
    }

    err = "unsupported instruction: " + rawLine;
    return false;
}

} // namespace

bool X64_AssembleLines(const std::string& text, std::uintptr_t baseAddr,
                       std::vector<std::uint8_t>& outBytes, std::string& errOut) {
    outBytes.clear();
    std::vector<std::string> lines;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line))
        lines.push_back(line);

    std::map<std::string, std::uintptr_t> syms;
    std::uintptr_t pc = baseAddr;
    for (const auto& l : lines) {
        std::string t = LowerTrim(l);
        std::size_t cmt = std::min(t.find("//"), t.find(';'));
        if (cmt != std::string::npos) t = LowerTrim(t.substr(0, cmt));
        if (t.empty()) continue;
        if (t.back() == ':') {
            syms[LowerTrim(t.substr(0, t.size() - 1))] = pc;
            continue;
        }
        std::vector<std::uint8_t> tmp;
        if (!AssembleLinePass(t, pc, syms, tmp, true, errOut))
            return false;
        pc += tmp.size();
    }

    pc = baseAddr;
    for (const auto& l : lines) {
        std::string t = LowerTrim(l);
        std::size_t cmt = std::min(t.find("//"), t.find(';'));
        if (cmt != std::string::npos) t = LowerTrim(t.substr(0, cmt));
        if (t.empty() || t.back() == ':') continue;
        std::size_t prevSz = outBytes.size();
        if (!AssembleLinePass(t, pc, syms, outBytes, false, errOut))
            return false;
        pc += (outBytes.size() - prevSz);
    }
    return true;
}

namespace {

int LuaDisassemble(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr) || addr == 0) {
        g_api.pushnil(L);
        g_api.pushstring(L, "invalid address");
        return 2;
    }

    std::size_t count = 16;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTNumber) {
        int ok = 0;
        long long c = g_api.tointegerx(L, 2, &ok);
        if (ok && c > 0 && c <= 4096)
            count = static_cast<std::size_t>(c);
    }

    std::uintptr_t cur = addr;
    for (std::size_t i = 0; i < count; ++i) {
        if (g_abort && g_abort->load(std::memory_order_acquire))
            g_api.error(L, "execution aborted by user");

        std::uint8_t buf[15]{};
        std::size_t avail = 0;
        while (avail < 15 && Mem_SafeRead(cur + avail, buf + avail, 1))
            ++avail;
        if (avail == 0) {
            if (i == 0) {
                g_api.pushnil(L);
                g_api.pushstring(L, "unreadable memory");
                return 2;
            }
            break;
        }
        if (i == 0)
            g_api.createtable(L, static_cast<int>(count), 0);

        X64Insn insn;
        if (!X64_Decode(cur, buf, avail, insn) || insn.length == 0)
            break;

        std::string bytesHex;
        for (std::size_t b = 0; b < insn.length; ++b) {
            char hx[4]{};
            _snprintf_s(hx, sizeof(hx), _TRUNCATE, b ? " %02X" : "%02X", insn.bytes[b]);
            bytesHex += hx;
        }

        g_api.createtable(L, 0, 9);
        g_api.pushinteger(L, static_cast<long long>(insn.addr));
        g_api.setfield(L, -2, "addr");
        g_api.pushinteger(L, static_cast<long long>(insn.length));
        g_api.setfield(L, -2, "length");
        g_api.pushlstring(L, bytesHex.data(), bytesHex.size());
        g_api.setfield(L, -2, "bytes");
        g_api.pushlstring(L, insn.mnemonic.data(), insn.mnemonic.size());
        g_api.setfield(L, -2, "mnemonic");
        g_api.pushlstring(L, insn.opStr.data(), insn.opStr.size());
        g_api.setfield(L, -2, "opStr");
        g_api.pushboolean(L, insn.isCall ? 1 : 0);
        g_api.setfield(L, -2, "isCall");
        g_api.pushboolean(L, insn.isJmp ? 1 : 0);
        g_api.setfield(L, -2, "isJmp");
        g_api.pushboolean(L, insn.isRet ? 1 : 0);
        g_api.setfield(L, -2, "isRet");
        if (insn.hasRipTarget)
            g_api.pushinteger(L, static_cast<long long>(insn.target));
        else
            g_api.pushnil(L);
        g_api.setfield(L, -2, "target");

        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
        cur += insn.length;
    }
    return 1;
}

int LuaGetInstructionLength(lua_State* L) {
    std::uintptr_t addr = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, addr)) {
        g_api.pushnil(L);
        return 1;
    }
    const std::size_t len = X64_GetInstructionLength(addr);
    if (len == 0) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushinteger(L, static_cast<long long>(len));
    return 1;
}

using FnRtlLookupEntryXref = PRUNTIME_FUNCTION(NTAPI*)(DWORD64, PDWORD64, PUNWIND_HISTORY_TABLE);

PRUNTIME_FUNCTION SehLookupEntryXref(FnRtlLookupEntryXref fn, DWORD64 pc, PDWORD64 imgBase) {
    __try {
        return fn(pc, imgBase, nullptr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

bool TryDecodeViaPdata(std::uintptr_t dispAddr, std::uintptr_t target, X64Insn& outInsn) {
    static FnRtlLookupEntryXref s_lookup = nullptr;
    if (!s_lookup) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll)
            s_lookup = reinterpret_cast<FnRtlLookupEntryXref>(GetProcAddress(ntdll, "RtlLookupFunctionEntry"));
    }
    if (!s_lookup)
        return false;

    DWORD64 imgBase = 0;
    PRUNTIME_FUNCTION rf = SehLookupEntryXref(s_lookup, static_cast<DWORD64>(dispAddr), &imgBase);
    if (!rf)
        return false;

    const std::uintptr_t fnStart = static_cast<std::uintptr_t>(imgBase + rf->BeginAddress);
    const std::uintptr_t fnEnd = static_cast<std::uintptr_t>(imgBase + rf->EndAddress);
    if (dispAddr < fnStart || dispAddr >= fnEnd || (dispAddr - fnStart) > 262144u)
        return false;

    std::uintptr_t pc = fnStart;
    while (pc <= dispAddr) {
        std::uint8_t ibuf[15]{};
        std::size_t avail = 0;
        while (avail < 15 && Mem_SafeRead(pc + avail, ibuf + avail, 1))
            ++avail;
        if (avail == 0)
            return false;
        X64Insn insn;
        if (!X64_Decode(pc, ibuf, avail, insn) || insn.length == 0)
            return false;
        if (insn.hasRipTarget && insn.target == target && insn.addr + insn.ripDispOffset == dispAddr) {
            outInsn = insn;
            return true;
        }
        pc += insn.length;
    }
    return false;
}

bool IsLikelyX64Prefix(std::uint8_t b) {
    return (b >= 0x40 && b <= 0x4F) || b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3;
}

int LuaFindCodeXrefs(lua_State* L) {
    std::uintptr_t target = 0;
    if (!Mem_GetAddressArg(g_api, L, 1, target)) {
        g_api.pushnil(L);
        return 1;
    }

    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> scanRanges;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) == kLuaTString) {
        std::size_t mlen = 0;
        const char* ms = g_api.tolstring(L, 2, &mlen);
        MemModInfo m;
        if (!Mem_FindModuleByName(ms ? std::string(ms, mlen) : std::string(), m)) {
            g_api.pushnil(L);
            return 1;
        }
        std::vector<MemSectionInfo> secs;
        if (Mem_GetModuleSections(m.base, secs)) {
            for (const auto& s : secs) {
                if (s.exec && s.size > 0)
                    scanRanges.emplace_back(s.base, s.base + s.size);
            }
        } else {
            scanRanges.emplace_back(m.base, m.base + m.size);
        }
    } else {
        scanRanges.emplace_back(0x10000u, 0x7FFFFFFFFFFFull);
    }

    std::size_t maxResults = 256;
    if (g_api.gettop(L) >= 3 && g_api.type(L, 3) == kLuaTNumber) {
        int ok = 0;
        long long mr = g_api.tointegerx(L, 3, &ok);
        if (ok && mr > 0)
            maxResults = static_cast<std::size_t>(mr);
    }

    struct CodeXref {
        X64Insn insn;
        const char* type;
    };
    std::vector<CodeXref> hits;
    constexpr std::size_t kChunk = 65536u;
    std::vector<std::uint8_t> buf(kChunk + 16);

    for (const auto& range : scanRanges) {
        std::uintptr_t cur = range.first;
        const std::uintptr_t endAddr = range.second;

        while (cur < endAddr && hits.size() < maxResults) {
            if (g_abort && g_abort->load(std::memory_order_acquire))
                g_api.error(L, "execution aborted by user");

            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
                break;
            const std::uintptr_t regBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            const std::uintptr_t regEnd = regBase + mbi.RegionSize;
            if (regEnd <= cur)
                break;

            const std::uintptr_t scanStart = (cur > regBase) ? cur : regBase;
            const std::uintptr_t scanEnd = (regEnd < endAddr) ? regEnd : endAddr;
            if (mbi.State == MEM_COMMIT && Mem_IsExecProtect(mbi.Protect) && scanEnd > scanStart) {
                std::uintptr_t pos = scanStart;
                while (pos < scanEnd && hits.size() < maxResults) {
                    if (g_abort && g_abort->load(std::memory_order_acquire))
                        g_api.error(L, "execution aborted by user");

                    const std::size_t remain = scanEnd - pos;
                    const std::size_t toRead = remain > (kChunk + 15) ? (kChunk + 15) : remain;
                    if (toRead < 4)
                        break;

                    if (Mem_SehRead(reinterpret_cast<const void*>(pos), buf.data(), toRead)) {
                        const std::size_t lim = toRead - 4;
                        for (std::size_t i = 0; i <= lim; ++i) {
                            std::int32_t disp = 0;
                            std::memcpy(&disp, &buf[i], 4);
                            const std::uintptr_t endIp = pos + i + 4;
                            const std::uintptr_t dst = static_cast<std::uintptr_t>(
                                static_cast<std::int64_t>(endIp) + static_cast<std::int64_t>(disp));
                            if (dst != target)
                                continue;

                            X64Insn bestInsn{};
                            bool foundInsn = TryDecodeViaPdata(pos + i, target, bestInsn);

                            if (!foundInsn) {
                                int bestScore = -1;
                                const std::size_t maxBack = i < 10 ? i : 10;
                                for (std::size_t back = 1; back <= maxBack; ++back) {
                                    X64Insn cand;
                                    const std::uint8_t* pStart = buf.data() + i - back;
                                    if (!X64_Decode(pos + i - back, pStart, toRead - (i - back), cand))
                                        continue;
                                    if (!cand.hasRipTarget || cand.target != target ||
                                        cand.addr + cand.ripDispOffset != pos + i ||
                                        cand.mnemonic == "db")
                                        continue;

                                    int score = static_cast<int>(back);
                                    if (cand.mnemonic.rfind("op_0f_", 0) == 0)
                                        score -= 100;
                                    // Prefer candidates whose leading bytes are genuine x64 prefixes (REX, 66/F2/F3/F0)
                                    for (std::size_t k = 0; k < back; ++k) {
                                        if (IsLikelyX64Prefix(pStart[k]))
                                            score += 10;
                                    }
                                    // Penalize accidental segment-override leads
                                    if (pStart[0] == 0x2E || pStart[0] == 0x36 || pStart[0] == 0x3E ||
                                        pStart[0] == 0x26 || pStart[0] == 0x64 || pStart[0] == 0x65)
                                        score -= 20;

                                    if (score > bestScore) {
                                        bestScore = score;
                                        bestInsn = cand;
                                        foundInsn = true;
                                    }
                                }
                            }

                            if (foundInsn) {
                                const char* kind = bestInsn.isCall ? "call"
                                                 : (bestInsn.isJmp || bestInsn.isCondJmp ? "jmp" : "rip_mem");
                                hits.push_back({bestInsn, kind});
                            }
                            if (hits.size() >= maxResults)
                                break;
                        }
                    }
                    if (pos + kChunk >= scanEnd)
                        break;
                    pos += kChunk;
                }
            }
            cur = regEnd;
        }
    }

    g_api.createtable(L, static_cast<int>(hits.size()), 0);
    for (std::size_t i = 0; i < hits.size(); ++i) {
        g_api.createtable(L, 0, 5);
        g_api.pushinteger(L, static_cast<long long>(hits[i].insn.addr));
        g_api.setfield(L, -2, "addr");
        g_api.pushinteger(L, static_cast<long long>(hits[i].insn.length));
        g_api.setfield(L, -2, "length");
        g_api.pushlstring(L, hits[i].insn.mnemonic.data(), hits[i].insn.mnemonic.size());
        g_api.setfield(L, -2, "mnemonic");
        g_api.pushlstring(L, hits[i].insn.opStr.data(), hits[i].insn.opStr.size());
        g_api.setfield(L, -2, "opStr");
        g_api.pushstring(L, hits[i].type);
        g_api.setfield(L, -2, "type");
        g_api.rawseti(L, -2, static_cast<long long>(i + 1));
    }
    return 1;
}

int LuaAssemble(lua_State* L) {
    std::size_t slen = 0;
    const char* s = g_api.tolstring(L, 1, &slen);
    if (!s) {
        g_api.pushnil(L);
        g_api.pushstring(L, "expected assembly string");
        return 2;
    }
    std::uintptr_t baseAddr = 0;
    if (g_api.gettop(L) >= 2 && g_api.type(L, 2) != kLuaTNil)
        Mem_GetAddressArg(g_api, L, 2, baseAddr);

    std::vector<std::uint8_t> bytes;
    std::string err;
    if (!X64_AssembleLines(std::string(s, slen), baseAddr, bytes, err)) {
        g_api.pushnil(L);
        g_api.pushlstring(L, err.data(), err.size());
        return 2;
    }
    g_api.pushlstring(L, reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return 1;
}

std::map<std::string, std::uintptr_t> g_aaSymbols;

int LuaAutoAssemble(lua_State* L) {
    std::size_t slen = 0;
    const char* s = g_api.tolstring(L, 1, &slen);
    if (!s) {
        g_api.pushboolean(L, 0);
        g_api.pushstring(L, "expected script string");
        return 2;
    }

    std::istringstream iss(std::string(s, slen));
    std::string rawLine;
    std::uintptr_t currentAddr = 0;
    std::map<std::string, std::uintptr_t> localSyms = g_aaSymbols;
    std::vector<std::string> pendingAsm;

    auto flushAsm = [&](std::string& err) -> bool {
        if (pendingAsm.empty())
            return true;
        if (currentAddr == 0) {
            err = "code emitted without target address or alloc()";
            return false;
        }
        std::string block;
        for (const auto& l : pendingAsm) {
            block += l;
            block.push_back('\n');
        }
        pendingAsm.clear();
        std::vector<std::uint8_t> bytes;
        if (!X64_AssembleLines(block, currentAddr, bytes, err))
            return false;
        if (!bytes.empty() && !Mem_SafeWrite(currentAddr, bytes.data(), bytes.size())) {
            err = "failed to write assembled bytes";
            return false;
        }
        currentAddr += bytes.size();
        return true;
    };

    std::string err;
    while (std::getline(iss, rawLine)) {
        std::string t = LowerTrim(rawLine);
        std::size_t cmt = std::min(t.find("//"), t.find(';'));
        if (cmt != std::string::npos)
            t = LowerTrim(t.substr(0, cmt));
        if (t.empty())
            continue;

        if (t.rfind("alloc(", 0) == 0 && t.back() == ')') {
            if (!flushAsm(err)) { g_api.pushboolean(L, 0); g_api.pushstring(L, err.c_str()); return 2; }
            std::string args = t.substr(6, t.size() - 7);
            std::size_t c1 = args.find(',');
            if (c1 == std::string::npos) {
                g_api.pushboolean(L, 0);
                g_api.pushstring(L, "alloc() expects name, size");
                return 2;
            }
            std::string name = LowerTrim(args.substr(0, c1));
            std::string szStr = LowerTrim(args.substr(c1 + 1));
            std::size_t sz = static_cast<std::size_t>(std::strtoull(szStr.c_str(), nullptr, 0));
            if (sz == 0) sz = 4096;
            void* mem = VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (!mem) {
                g_api.pushboolean(L, 0);
                g_api.pushstring(L, "VirtualAlloc failed");
                return 2;
            }
            localSyms[name] = reinterpret_cast<std::uintptr_t>(mem);
            continue;
        }
        if (t.rfind("dealloc(", 0) == 0 && t.back() == ')') {
            if (!flushAsm(err)) { g_api.pushboolean(L, 0); g_api.pushstring(L, err.c_str()); return 2; }
            std::string name = LowerTrim(t.substr(8, t.size() - 9));
            auto it = localSyms.find(name);
            if (it != localSyms.end()) {
                VirtualFree(reinterpret_cast<void*>(it->second), 0, MEM_RELEASE);
                localSyms.erase(it);
                g_aaSymbols.erase(name);
            }
            continue;
        }
        if (t.rfind("registersymbol(", 0) == 0 && t.back() == ')') {
            std::string name = LowerTrim(t.substr(15, t.size() - 16));
            auto it = localSyms.find(name);
            if (it != localSyms.end())
                g_aaSymbols[name] = it->second;
            continue;
        }
        if (t.rfind("unregistersymbol(", 0) == 0 && t.back() == ')') {
            std::string name = LowerTrim(t.substr(17, t.size() - 18));
            g_aaSymbols.erase(name);
            continue;
        }
        if (t.rfind("label(", 0) == 0 && t.back() == ')') {
            continue;
        }
        if (t.back() == ':' && t.find(' ') == std::string::npos) {
            std::string lbl = LowerTrim(t.substr(0, t.size() - 1));
            auto it = localSyms.find(lbl);
            if (it != localSyms.end()) {
                if (!flushAsm(err)) { g_api.pushboolean(L, 0); g_api.pushstring(L, err.c_str()); return 2; }
                currentAddr = it->second;
                continue;
            }
            std::uintptr_t exprAddr = 0;
            if (Mem_ResolveAddressExpr(lbl, exprAddr)) {
                if (!flushAsm(err)) { g_api.pushboolean(L, 0); g_api.pushstring(L, err.c_str()); return 2; }
                currentAddr = exprAddr;
                continue;
            }
        }
        pendingAsm.push_back(t);
    }

    if (!flushAsm(err)) {
        g_api.pushboolean(L, 0);
        g_api.pushstring(L, err.c_str());
        return 2;
    }

    g_api.pushboolean(L, 1);
    g_api.createtable(L, 0, static_cast<int>(localSyms.size()));
    for (const auto& kv : localSyms) {
        g_api.pushinteger(L, static_cast<long long>(kv.second));
        g_api.setfield(L, -2, kv.first.c_str());
    }
    return 2;
}

void RegFn(lua_State* L, const char* name, lua_CFunction fn) {
    g_api.pushcclosure(L, fn, 0);
    g_api.setglobal(L, name);
}

} // namespace

void LuaDisasm_Register(const LuaApi& api, lua_State* L, const std::atomic<bool>* abortFlag) {
    g_api = api;
    g_abort = abortFlag;

    RegFn(L, "disassemble", LuaDisassemble);
    RegFn(L, "getInstructionLength", LuaGetInstructionLength);
    RegFn(L, "findCodeXrefs", LuaFindCodeXrefs);
    RegFn(L, "assemble", LuaAssemble);
    RegFn(L, "autoAssemble", LuaAutoAssemble);
}
