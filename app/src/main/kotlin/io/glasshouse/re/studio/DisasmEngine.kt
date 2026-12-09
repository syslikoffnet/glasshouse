/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.studio

import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.Instruction
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.FieldReference
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.reference.TypeReference
import kotlin.math.abs

/*
 * Disassembler core — the part that makes GLASSHOUSE behave like a real reversing tool
 * instead of a text viewer.
 *
 * Pipeline for one method:
 *   dexlib2 instructions
 *     → linear listing with real bytecode offsets (what IDA calls addresses)
 *     → basic blocks by branch targets / fallthrough
 *     → typed operands (string / type / field / method) for clickable data
 *     → pseudo-C with goto/labels (structure recovery lite)
 *     → per-register def-use and constant propagation -> "where does this come from"
 *
 * Everything is pure Kotlin over dexlib2 objects: no android.* dependencies, so the whole
 * pipeline can be compiled and unit-tested on the JVM (see tools/StudioCheck.kt).
 */

data class Operand(
    val text: String,
    val kind: OperandKind,
    /** Target class for TYPE/FIELD/METHOD/StringReference, null for plain values. */
    val className: String? = null,
    val member: String? = null,
    val value: String? = null
)

enum class OperandKind { PLAIN, STRING, TYPE, FIELD, METHOD, REGISTER, OFFSET, NUMBER }

data class InsnLine(
    val offset: Int,
    val mnemonic: String,
    val operands: List<Operand>,
    val raw: String,
    val branchTarget: Int? = null,
    val isCall: Boolean = false,
    val isReturn: Boolean = false,
    val isCondBranch: Boolean = false,
    val isSwitch: Boolean = false
) {
    /** Text operand of a call, used to follow edges and to build xrefs. */
    val callTarget: Operand? get() = if (isCall) operands.firstOrNull { it.kind == OperandKind.METHOD } else null
}

data class BasicBlock(
    val id: Int,
    val start: Int,
    val end: Int,
    val successors: List<Int>,
    val lines: List<InsnLine>,
    val isEntry: Boolean = false,
    val isExit: Boolean = false
)

data class MethodListing(
    val className: String,
    val methodName: String,
    val signature: String,
    val accessFlags: String,
    val returnType: String,
    val parameterTypes: List<String>,
    val registerCount: Int,
    val lines: List<InsnLine>,
    val blocks: List<BasicBlock>,
    val codeSize: Int
) {
    /** Offset → line, for jump-to-address. */
    val byOffset: Map<Int, InsnLine> = lines.associateBy { it.offset }

    fun lineAt(offset: Int): InsnLine? = byOffset[offset] ?: lines.lastOrNull { it.offset <= offset }
}

data class FieldDef(
    val name: String,
    val type: String,
    val accessFlags: String
)

data class ClassListing(
    val name: String,
    val superClass: String?,
    val interfaces: List<String>,
    val accessFlags: String,
    val sourceFile: String?,
    val fields: List<FieldDef>,
    val methods: List<MethodSig>
)

data class MethodSig(
    val name: String,
    val descriptor: String,
    val accessFlags: String,
    val returnType: String,
    val parameterTypes: List<String>,
    val isConstructor: Boolean = false,
    val hasCode: Boolean = true
) {
    val display: String get() = "$name(" + parameterTypes.joinToString(", ") { DisasmEngine.run { it.simpleType() } } + ")"
    val shortName: String get() = if (isConstructor) name.substringAfterLast('$').ifBlank { "init" } else name
}

/** One register (or parameter slot) with the constants and types we can prove. */
data class TrackedVar(
    val register: Int,
    val isParameter: Boolean,
    val name: String,
    val type: String,
    /** Distinct constants assigned to the register across the method. */
    val constants: List<String>,
    /** First assignment location, for the "defined at" jump. */
    val definedAt: Int?,
    val useCount: Int
)

data class MethodAnalysis(
    val listing: MethodListing,
    val vars: List<TrackedVar>,
    val calls: List<Operand>,
    val strings: List<String>,
    val types: List<String>,
    /** Pseudo-C listing. */
    val pseudoC: String
)

data class XrefHit(
    val fromClass: String,
    val fromMethod: String,
    val offset: Int,
    val kind: String,
    val detail: String
)

object DisasmEngine {

    private const val MAX_BLOCKS = 600
    private const val MAX_INSNS = 4000

    /* ------------------------------------------------------------------ */
    /* Listings                                                            */
    /* ------------------------------------------------------------------ */

    fun classListing(cls: ClassDef): ClassListing = ClassListing(
        name = cls.type.readableType(),
        superClass = cls.superclass?.readableType(),
        interfaces = cls.interfaces.map { it.readableType() },
        accessFlags = accessFlags(cls.accessFlags),
        sourceFile = cls.sourceFile,
        fields = cls.fields.map { FieldDef(it.name, it.type.readableType(), accessFlags(it.accessFlags)) },
        methods = cls.methods.map {
            MethodSig(
                name = it.name,
                descriptor = it.definingClass + "->" + it.name + "(" + it.parameterTypes.joinToString("") + ")" + it.returnType,
                accessFlags = accessFlags(it.accessFlags),
                returnType = it.returnType.readableType(),
                parameterTypes = it.parameterTypes.map { p -> p.readableType() },
                isConstructor = it.name == "<init>",
                hasCode = it.implementation != null
            )
        }
    )

    fun methodListing(cls: ClassDef, method: Method): MethodListing {
        val code = method.implementation
        val className = cls.type.readableType()
        val params = method.parameterTypes.map { it.readableType() }

        if (code == null) {
            return MethodListing(
                className, method.name, signature(method), accessFlags(method.accessFlags),
                method.returnType.readableType(), params, 0, emptyList(), emptyList(), 0
            )
        }

        val instructionList = code.instructions.toList()
        val lines = ArrayList<InsnLine>(instructionList.size)
        var offset = 0
        for (insn in instructionList) {
            if (lines.size >= MAX_INSNS) break
            lines += decode(insn, offset)
            offset += insn.codeUnits
        }

        val blocks = buildBlocks(lines)
        return MethodListing(
            className = className,
            methodName = method.name,
            signature = signature(method),
            accessFlags = accessFlags(method.accessFlags),
            returnType = method.returnType.readableType(),
            parameterTypes = params,
            registerCount = code.registerCount,
            lines = lines,
            blocks = blocks,
            codeSize = lines.size
        )
    }

    /* ------------------------------------------------------------------ */
    /* Instruction decoding                                                */
    /* ------------------------------------------------------------------ */

    private fun decode(insn: Instruction, offset: Int): InsnLine {
        val mnemonic = insn.opcode.name.lowercase().replace('_', ' ')
        val branches = insn as? org.jf.dexlib2.iface.instruction.OffsetInstruction
        val target = branches?.let { offset + it.codeOffset }
        val ops = ArrayList<Operand>()
        var isCall = false

        if (insn is ReferenceInstruction) {
            when (val ref = insn.reference) {
                is StringReference -> ops += Operand(ref.string.quote(), OperandKind.STRING, value = ref.string)
                is MethodReference -> {
                    isCall = true
                    ops += Operand(
                        ref.definingClass.readableType() + "." + ref.name,
                        OperandKind.METHOD,
                        ref.definingClass.readableType(),
                        ref.name
                    )
                }
                is FieldReference -> ops += Operand(
                    ref.definingClass.readableType() + "." + ref.name,
                    OperandKind.FIELD,
                    ref.definingClass.readableType(),
                    ref.name
                )
                is TypeReference -> ops += Operand(ref.type.readableType(), OperandKind.TYPE, ref.type.readableType())
                else -> ops += Operand(ref.toString(), OperandKind.PLAIN)
            }
            ops += registersOf(insn)
        } else {
            ops += registersOf(insn)
            numericOperands(insn)?.let { ops += it }
        }

        if (target != null) ops += Operand("loc_%04X".format(target), OperandKind.OFFSET, value = target.toString())

        val raw = buildString {
            append(mnemonic)
            if (ops.isNotEmpty()) append(' ').append(ops.joinToString(", ") { it.text })
        }

        return InsnLine(
            offset = offset,
            mnemonic = mnemonic,
            operands = ops,
            raw = raw,
            branchTarget = target,
            isCall = isCall && mnemonic.startsWith("invoke"),
            isReturn = mnemonic.startsWith("return"),
            isCondBranch = target != null && mnemonic.startsWith("if"),
            isSwitch = mnemonic.startsWith("packed-switch") || mnemonic.startsWith("sparse-switch")
        )
    }

    /**
     * Registers as written in the bytecode. dexlib2 splits them across several interfaces:
     * invoke/range instructions are VariableRegisterInstruction, the rest are 1–3 register
     * instructions. The range form must be expanded here, otherwise calls print without args.
     */
    private fun registersOf(insn: Instruction): Operand {
        val regs = when (insn) {
            is org.jf.dexlib2.iface.instruction.RegisterRangeInstruction ->
                (insn.startRegister until (insn.startRegister + insn.registerCount)).toList()
            is org.jf.dexlib2.iface.instruction.FiveRegisterInstruction ->
                listOf(insn.registerC, insn.registerD, insn.registerE, insn.registerF, insn.registerG)
                    .take(insn.registerCount)
            is org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction ->
                listOf(insn.registerA, insn.registerB, insn.registerC)
            is org.jf.dexlib2.iface.instruction.TwoRegisterInstruction -> listOf(insn.registerA, insn.registerB)
            is org.jf.dexlib2.iface.instruction.OneRegisterInstruction -> listOf(insn.registerA)
            else -> emptyList()
        }
        return Operand(regs.joinToString(", ") { "v$it" }, OperandKind.REGISTER)
    }

    private fun numericOperands(insn: Instruction): Operand? {
        val literal = (insn as? org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction)?.narrowLiteral
            ?: (insn as? org.jf.dexlib2.iface.instruction.WideLiteralInstruction)?.wideLiteral
        return when (literal) {
            null -> null
            is Int -> Operand("0x%X".format(literal), OperandKind.NUMBER, value = literal.toString())
            is Long -> Operand("0x%X".format(literal), OperandKind.NUMBER, value = literal.toString())
            else -> Operand(literal.toString(), OperandKind.NUMBER)
        }
    }

    /* ------------------------------------------------------------------ */
    /* Basic blocks                                                        */
    /* ------------------------------------------------------------------ */

    fun buildBlocks(lines: List<InsnLine>): List<BasicBlock> {
        if (lines.isEmpty()) return emptyList()

        val leaders = sortedSetOf(0)
        lines.forEachIndexed { index, line ->
            line.branchTarget?.let { target -> leaders += target }
            if (line.isReturn) lines.getOrNull(index + 1)?.let { leaders += it.offset }
            if (line.isCondBranch) lines.getOrNull(index + 1)?.let { leaders += it.offset }
        }

        val sorted = lines.sortedBy { it.offset }
        val indexByOffset = sorted.withIndex().associate { it.value.offset to it.index }
        val starts = leaders.filter { indexByOffset.containsKey(it) }.sorted()
        val blocks = ArrayList<BasicBlock>(starts.size.coerceAtMost(MAX_BLOCKS))

        starts.forEachIndexed { blockIndex, start ->
            if (blockIndex >= MAX_BLOCKS) return@forEachIndexed
            val startIdx = indexByOffset[start] ?: return@forEachIndexed
            val nextStart = starts.getOrNull(blockIndex + 1)
            val endIdx = if (nextStart != null) (indexByOffset[nextStart] ?: sorted.size) - 1 else sorted.size - 1
            val blockLines = sorted.subList(startIdx, (endIdx + 1).coerceAtMost(sorted.size))
            val last = blockLines.lastOrNull()
            val fallthroughNext = starts.getOrNull(blockIndex + 1)

            val successors = LinkedHashSet<Int>()
            last?.branchTarget?.let { if (indexByOffset.containsKey(it)) successors += it }
            val isTerminator = last?.isReturn == true
            if (!isTerminator && fallthroughNext != null) successors += fallthroughNext

            blocks += BasicBlock(
                id = blockIndex,
                start = start,
                end = last?.offset ?: start,
                successors = successors.toList(),
                lines = blockLines,
                isEntry = blockIndex == 0,
                isExit = isTerminator
            )
        }
        return blocks
    }

    /* ------------------------------------------------------------------ */
    /* Analysis: data flow lite + pseudo-C                                 */
    /* ------------------------------------------------------------------ */

    fun analyze(listing: MethodListing): MethodAnalysis {
        val callOps = listing.lines.mapNotNull { it.callTarget }
        val strings = listing.lines.flatMap { line ->
            line.operands.filter { it.kind == OperandKind.STRING }.mapNotNull { it.value }
        }.distinct()
        val types = listing.lines.flatMap { line ->
            line.operands.filter { it.kind == OperandKind.TYPE || it.kind == OperandKind.FIELD }
                .mapNotNull { it.className }
        }.distinct()

        val vars = trackRegisters(listing)
        val pseudo = pseudoC(listing)

        return MethodAnalysis(listing, vars, callOps, strings, types, pseudo)
    }

    /**
     * Register tracking without a full SSA construction: for every register we keep the
     * constants seen and the first write offset. That is enough to answer the questions a
     * reverse engineer actually asks — "is this a loop counter", "what string lands here",
     * "which register holds the intent".
     */
    private fun trackRegisters(listing: MethodListing): List<TrackedVar> {
        data class Acc(var constants: MutableSet<String> = LinkedHashSet(), var definedAt: Int? = null, var uses: Int = 0, var type: String = "?")

        val slots = HashMap<Int, Acc>()
        fun acc(reg: Int) = slots.getOrPut(reg) { Acc() }

        for (line in listing.lines) {
            val regs = line.operands.firstOrNull { it.kind == OperandKind.REGISTER }
                ?.text?.split(", ")?.mapNotNull { it.removePrefix("v").toIntOrNull() } ?: emptyList()
            val const = line.operands.firstOrNull { it.kind == OperandKind.NUMBER }?.value
            val type = line.operands.firstOrNull { it.kind == OperandKind.TYPE }?.className

            regs.forEachIndexed { index, reg ->
                val slot = acc(reg)
                if (index == 0 && isWrite(line.mnemonic)) {
                    if (slot.definedAt == null) slot.definedAt = line.offset
                    if (const != null) slot.constants += const
                    if (type != null) slot.type = type
                } else {
                    slot.uses++
                }
            }
        }

        return slots.entries.sortedBy { it.key }.map { (reg, slot) ->
            val isParam = reg >= listing.registerCount - listing.parameterTypes.size
            TrackedVar(
                register = reg,
                isParameter = isParam,
                name = if (isParam) "arg${reg - (listing.registerCount - listing.parameterTypes.size)}" else "v$reg",
                type = slot.type,
                constants = slot.constants.take(6).toList(),
                definedAt = slot.definedAt,
                useCount = slot.uses
            )
        }
    }

    private fun isWrite(mnemonic: String): Boolean = when {
        mnemonic.startsWith("const") -> true
        mnemonic.startsWith("move") -> true
        mnemonic.startsWith("new-") -> true
        mnemonic.startsWith("iget") || mnemonic.startsWith("sget") -> true
        mnemonic.startsWith("add-") || mnemonic.startsWith("sub-") || mnemonic.startsWith("mul-") ||
            mnemonic.startsWith("div-") || mnemonic.startsWith("rem-") || mnemonic.startsWith("and-") ||
            mnemonic.startsWith("or-") || mnemonic.startsWith("xor-") || mnemonic.startsWith("shl-") ||
            mnemonic.startsWith("shr-") || mnemonic.startsWith("ushr-") -> true
        mnemonic.startsWith("invoke") -> true // result lands in v0..vN
        else -> false
    }

    /** Structure-recovery lite: linear listing + labels + goto for branches. */
    fun pseudoC(listing: MethodListing): String {
        val sb = StringBuilder()
        val labelFor = listing.blocks.associate { it.start to "L_${it.start.toString(16)}" }
        val byOffset = listing.byOffset

        sb.append("// ${listing.className}\n")
        sb.append("// ${listing.accessFlags} ${listing.returnType} ${listing.methodName}(")
        sb.append(listing.parameterTypes.joinToString(", ")).append(")\n\n")

        listing.blocks.forEach { block ->
            sb.append(labelFor[block.start]).append(":  // block ${block.id}\n")
            val body = block.lines.toMutableList()

            // Ретрай на последней инструкции блока: ветвление описываем человеческим if/goto.
            val last = body.lastOrNull()
            if (last != null && last.branchTarget != null && labelFor.containsKey(last.branchTarget)) {
                body.removeAt(body.lastIndex)
                if (last.isCondBranch) {
                    val cond = last.operands.filter { it.kind != OperandKind.OFFSET }.joinToString(" ") { it.text }
                    sb.append("    if ($cond) goto ${labelFor[last.branchTarget]};\n")
                } else if (last.isSwitch) {
                    sb.append("    switch (${last.operands.firstOrNull { it.kind != OperandKind.OFFSET }?.text ?: "?"}) ")
                        .append("{ /* ${block.successors.size} ветвей */ }\n")
                } else {
                    sb.append("    goto ${labelFor[last.branchTarget]};\n")
                }
            }

            body.forEach { line -> sb.append("    ").append(render(line)).append(";\n") }

            if (block.isExit) sb.append("    // return\n")
            sb.append('\n')
        }
        return sb.toString().trimEnd()
    }

    private fun render(line: InsnLine): String {
        if (!line.isCall) return line.raw
        val target = line.callTarget ?: return line.raw
        val args = line.operands.filter { it.kind == OperandKind.REGISTER }.firstOrNull()?.text ?: ""
        return "${target.text}({ $args })"
    }

    /* ------------------------------------------------------------------ */
    /* Xrefs across the whole dex set                                      */
    /* ------------------------------------------------------------------ */

    fun xrefsOfMember(classes: List<ClassDef>, className: String, member: String): List<XrefHit> {
        val wanted = className.normalizeType()
        val hits = ArrayList<XrefHit>()
        for (cls in classes) {
            for (method in cls.methods) {
                val code = method.implementation ?: continue
                var offset = 0
                for (insn in code.instructions) {
                    val insnOffset = offset
                    offset += insn.codeUnits
                    if (insn !is ReferenceInstruction) continue
                    val ref = insn.reference
                    val targetClass = when (ref) {
                        is MethodReference -> ref.definingClass
                        is FieldReference -> ref.definingClass
                        is TypeReference -> ref.type
                        else -> null
                    } ?: continue
                    if (targetClass != wanted) continue
                    val name = when (ref) {
                        is MethodReference -> ref.name
                        is FieldReference -> ref.name
                        else -> ""
                    }
                    if (name.isNotEmpty() && !name.equals(member, ignoreCase = true)) continue
                    if (hits.size >= 300) return hits
                    hits += XrefHit(
                        fromClass = cls.type.readableType(),
                        fromMethod = method.name,
                        offset = insnOffset,
                        kind = when (ref) {
                            is MethodReference -> "call"
                            is FieldReference -> "field"
                            else -> "type"
                        },
                        detail = ref.toString()
                    )
                }
            }
        }
        return hits
    }

    /* ------------------------------------------------------------------ */
    /* Helpers                                                             */
    /* ------------------------------------------------------------------ */

    fun signature(method: Method): String =
        method.definingClass.readableType() + "." + method.name +
            "(" + method.parameterTypes.joinToString("") { it } + ")" + method.returnType

    fun accessFlags(flags: Int): String {
        val out = ArrayList<String>()
        fun add(bit: Int, name: String) {
            if (flags and bit != 0) out += name
        }
        add(0x1, "public"); add(0x2, "private"); add(0x4, "protected")
        add(0x8, "static"); add(0x10, "final"); add(0x200, "interface")
        add(0x400, "abstract"); add(0x1000, "synthetic"); add(0x10000, "constructor")
        add(0x800, "annotation"); add(0x2000, "verified")
        return out.joinToString(" ").ifBlank { "package" }
    }

    /** Absolute distance helper used by the diff view. */
    fun distance(a: Int, b: Int): Int = abs(a - b)
}

/* ------------------------------------------------------------------ */
/* Type helpers — top level so they apply to any CharSequence          */
/* ------------------------------------------------------------------ */

fun CharSequence.readableType(): String {
    val raw = toString()
    return when {
        raw.length > 2 && raw.startsWith("L") && raw.endsWith(";") ->
            raw.substring(1, raw.length - 1).replace('/', '.')
        else -> raw
    }
}

fun CharSequence.normalizeType(): String {
    val raw = toString()
    return when {
        raw.startsWith("L") && raw.endsWith(";") -> raw
        raw.contains('.') || raw.contains('$') -> "L" + raw.replace('.', '/') + ";"
        else -> raw
    }
}

fun CharSequence.simpleType(): String {
    val raw = toString()
    return when {
        raw.startsWith("[") -> "array"
        raw.contains('.') -> raw.substringAfterLast('.')
        else -> raw
    }
}

fun String.quote(): String = "\"" + replace("\\", "\\\\").replace("\"", "\\\"") + "\""
