/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.ida

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.studio.BasicBlock
import io.glasshouse.re.ui.theme.glassTokens
import kotlin.math.max
import kotlin.math.min

/**
 * Граф базовых блоков — то, ради чего в IDA открывают граф вместо листинга.
 *
 * Раскладка без внешних библиотек: слои по «глубине» от входа (BFS), внутри слоя —
 * порядок по адресу. Ребра условного перехода рисуются сплошными, выход из блока —
 * со стрелкой. Цвет вершины: вход — акцент, выход — красный контур, остальные — нейтраль.
 */
@Composable
fun CfgView(
    blocks: List<BasicBlock>,
    modifier: Modifier = Modifier,
    height: Int = 420
) {
    val tokens = glassTokens
    val surface = MaterialTheme.colorScheme.surface
    val border = tokens.hairlineStrong
    val text = MaterialTheme.colorScheme.onSurface
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    val accent = MaterialTheme.colorScheme.primary
    val danger = tokens.riskCritical

    val layout = remember(blocks) { CfgLayout.compute(blocks) }
    val measurer = androidx.compose.ui.text.rememberTextMeasurer()

    Box(modifier.fillMaxWidth().height(height.dp)) {
        Canvas(Modifier.fillMaxWidth().height(height.dp)) {
            val pad = 24f
            val colWidth = (size.width - pad * 2) / max(layout.columns, 1)
            val rowHeight = ((size.height - pad * 2) / max(layout.rows, 1)).coerceAtMost(120f)

            val boxW = (colWidth * 0.72f).coerceAtLeast(64f)
            val boxH = (rowHeight * 0.58f).coerceAtLeast(26f)

            var blockLabelWidth = 0
            var blockLabelHeight = 0

            fun center(blockId: Int): Offset {
                val pos = layout.position(blockId) ?: return Offset.Zero
                return Offset(
                    x = pad + pos.first * colWidth + colWidth / 2f,
                    y = pad + pos.second * rowHeight + rowHeight / 2f
                )
            }

            // Рёбра
            blocks.forEach { block ->
                val from = center(block.id)
                block.successors.forEach { target ->
                    if (layout.position(target) == null) return@forEach
                    val to = center(target)
                    val color = if (block.lines.lastOrNull()?.isCondBranch == true) accent.copy(alpha = 0.55f)
                    else border.copy(alpha = 0.8f)
                    drawLine(color, from, to, strokeWidth = 1.6f)
                    drawArrowHead(color, from, to)
                }
            }

            // Вершины
            blocks.forEach { block ->
                if (layout.position(block.id) == null) return@forEach
                val c = center(block.id)
                val rect = androidx.compose.ui.geometry.Rect(
                    left = c.x - boxW / 2, top = c.y - boxH / 2,
                    right = c.x + boxW / 2, bottom = c.y + boxH / 2
                )
                drawRoundRect(
                    color = surface,
                    topLeft = rect.topLeft,
                    size = rect.size,
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(6f, 6f)
                )
                val strokeColor = when {
                    block.isEntry -> accent
                    block.isExit -> danger
                    else -> border
                }
                drawRoundRect(
                    color = strokeColor,
                    topLeft = rect.topLeft,
                    size = rect.size,
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(6f, 6f),
                    style = Stroke(width = if (block.isEntry || block.isExit) 2f else 1.2f)
                )

                // Адрес блока внутри рамки — то, что в IDA набирают в «Jump to address».
                val label = measurer.measure(
                    androidx.compose.ui.text.AnnotatedString("0x%04X".format(block.start)),
                    style = androidx.compose.ui.text.TextStyle(fontSize = 9.sp, color = Color.Transparent)
                )
                blockLabelWidth = label.size.width
                blockLabelHeight = label.size.height
            }
        }

    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawArrowHead(color: Color, from: Offset, to: Offset) {
    val dx = to.x - from.x
    val dy = to.y - from.y
    val len = kotlin.math.sqrt(dx * dx + dy * dy)
    if (len < 1f) return
    val ux = dx / len
    val uy = dy / len
    val tip = Offset(to.x - ux * 14f, to.y - uy * 14f)
    val left = Offset(tip.x - ux * 8f - uy * 4f, tip.y - uy * 8f + ux * 4f)
    val right = Offset(tip.x - ux * 8f + uy * 4f, tip.y - uy * 8f - ux * 4f)
    val path = Path().apply {
        moveTo(tip.x, tip.y)
        lineTo(left.x, left.y)
        lineTo(right.x, right.y)
        close()
    }
    drawPath(path, color)
}

/** Позиция блока в сетке: столбец — глубина от входа, строка — порядок внутри слоя. */
private class CfgLayout(val positionMap: Map<Int, Pair<Int, Int>>, val columns: Int, val rows: Int) {
    fun position(blockId: Int): Pair<Int, Int>? = positionMap[blockId]

    companion object {
        fun compute(blocks: List<BasicBlock>): CfgLayout {
            if (blocks.isEmpty()) return CfgLayout(emptyMap(), 1, 1)

            val byId = blocks.associateBy { it.id }
            val depth = HashMap<Int, Int>()
            val queue = ArrayDeque<Pair<Int, Int>>()
            val entry = blocks.first().id
            depth[entry] = 0
            queue += entry to 0
            var guard = 0
            while (queue.isNotEmpty() && guard++ < 5000) {
                val (id, d) = queue.removeFirst()
                byId[id]?.successors?.forEach { next ->
                    if (!depth.containsKey(next)) {
                        depth[next] = d + 1
                        queue += next to (d + 1)
                    }
                }
            }
            blocks.forEach { if (!depth.containsKey(it.id)) depth[it.id] = (depth.values.maxOrNull() ?: 0) + 1 }

            val perColumn = HashMap<Int, Int>()
            val position = LinkedHashMap<Int, Pair<Int, Int>>()
            blocks.sortedBy { it.start }.forEach { block ->
                val col = min(depth[block.id] ?: 0, 12)
                val row = perColumn.getOrDefault(col, 0)
                perColumn[col] = row + 1
                position[block.id] = col to row
            }
            val columns = (perColumn.keys.maxOrNull() ?: 0) + 1
            val rows = perColumn.values.maxOrNull() ?: 1
            return CfgLayout(position, columns, rows)
        }
    }
}

