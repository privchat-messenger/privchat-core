// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
    // Se declara aqui con `apply false` y no solo en `:app`: quitarlo de la
    // raiz reordena la resolucion del classpath y, sin red, deja de encontrar
    // transitivas que si estan cacheadas por este camino (probado el
    // 2026-09-11: `error_prone_annotations` sin version cacheada). El arbol de
    // PC no tiene `:app`, asi que alli este plugin se resuelve pero no se
    // aplica; para que eso funcione sin red hace falta el artefacto de AGP en
    // la cache de esa maquina (ver §7, «Empaquetar el escritorio»).
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    // Desde el 2026-09-18 :nucleo es multiplataforma (docs/diseno-apple.md, B0).
    alias(libs.plugins.kotlin.multiplatform) apply false
    // Declarado aqui con `apply false` a proposito: aplicarlo directamente en
    // el modulo da «already on the classpath with an unknown version».
    alias(libs.plugins.compose.multiplatform) apply false
}