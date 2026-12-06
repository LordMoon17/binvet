# Especificación de Ingeniería y Arquitectura Congelada — `binvet v0.1.0`

Este documento constituye la referencia arquitectónica única y congelada de **`binvet v0.1.0`** (nombre verificado libre en `PyPI` y `crates.io`). Consolida todas las decisiones de las Fases 3 y 4 y resuelve de forma vinculante las observaciones finales sobre ELF extendido, ZIP/ZIP64, taxonomía honesta de resolución de dependencias, políticas `manylinux`/`musllinux`, determinismo en CI y consistencia estructural del repositorio.

---

## 1. Integridad Criptográfica de Descargas Remotas (Eliminación de `--lazy-range`)

### 1.1 Fundamento criptográfico
1. **Qué autentica realmente PyPI (`PEP 691` + `PEP 658` + `PEP 740`):** Al consultar `https://pypi.org/simple/<pkg>/` con `Accept: application/vnd.pypi.simple.v1+json`, el índice entrega únicamente:
   * `hashes.sha256`: el digest `SHA-256` lineal (construcción Merkle–Damgård) del archivo `.whl` **completo**.
   * `core-metadata`: el digest `SHA-256` de `.dist-info/METADATA` (nunca de `.dist-info/RECORD`).
   * Las atestaciones Sigstore (`PEP 740`) firman el `SHA-256` del `.whl` íntegro, no un árbol de Merkle por entradas ZIP ni una firma sobre `RECORD`.
2. **Invalidez de `HTTP 206 Range` + `RECORD`:** Verificar entradas contra `.dist-info/RECORD` comprueba coherencia interna, no autenticidad de origen. Dado que el `SHA-256` lineal de $B_0 \dots B_{n-1}$ no permite autenticar un subrango $[k, n-1]$ sin procesar $B_0 \dots B_{k-1}$, un proxy, caché o espejo `--index-url` malicioso podría responder a peticiones `Range` entregando un par `(RECORD, .so)` alterado cuyos hashes internos coincidan entre sí, eludiendo `hashes.sha256` de PyPI.

### 1.2 Protocolo único de adquisición remota congelado en `v0.1.0`
> [!IMPORTANT]
> **No existe `--lazy-range` en `binvet v0.1.0`.** Todo artefacto remoto debe superar la verificación `SHA-256` del archivo completo antes de entrar a cualquier parser binario.

1. **Auditoría de Matriz de Release (`0` bytes de ruedas descargados):** Opera exclusivamente sobre nombres de archivo PEP 427, `requires-python` y banderas `yanked` del JSON `PEP 691` recibido sobre HTTPS (`rustls` TLS 1.2/1.3 + raíces `webpki-roots`; rechazo estricto de esquemas `http://` salvo loopback explícito `127.0.0.1` / `[::1]` en tests de integración).
2. **Descarga Selectiva Completa y Autenticada:**
   * Solo se descargan de la versión base aquellas ruedas Linux que **emparejan** con las ruedas presentes en `dist/`.
   * Lectura incremental acotada por `--max-download-bytes` (por defecto `268,435,456` bytes = `256 MiB`) alimentando un `Sha256` incremental y validando también `size` cuando `PEP 691` lo declara.
   * **Barrera criptográfica obligatoria:** Si falta `hashes.sha256` o `actual_sha256 != expected_sha256`, `binvet` descarta el buffer inmediatamente y aborta con código de salida `2` (`CRYPTO_INTEGRITY_ERROR`). **Ningún byte entra a `binvet-archive` ni a `binvet-elf` sin haber validado antes el `SHA-256` íntegro.**
   * Almacenamiento en caché local direccionada por contenido (`<cache_dir>/sha256/<digest>.whl`) con revalidación `SHA-256` en cada lectura desde disco y soporte `--offline`.

---

## 2. Especificación Endurecida del Parser ZIP / ZIP64 (`binvet-archive`)

### 2.1 Estructuras finales de archivo y soporte completo ZIP64
Todas las firmas PKWARE se validan en orden little-endian exacto:
* Local File Header (`LFH`): `0x04034b50`
* Data Descriptor (`DD` firmado): `0x08074b50`
* Central Directory File Header (`CDFH`): `0x02014b50`
* ZIP64 End of Central Directory Record (`ZIP64 EOCD`): `0x06064b50`
* ZIP64 End of Central Directory Locator (`ZIP64 Locator`): `0x07064b50`
* End of Central Directory Record (`EOCD`): `0x06054b50`

Reglas de validación estructural del tráiler:
1. **EOCD estándar sin bytes basura finales:** Búsqueda acotada en los últimos `65,557` bytes (`22 + 65,535`) exigiendo `eocd_offset + 22 + comment_len == archive_len`. Si existen bytes posteriores al comentario del EOCD o múltiples discos (`disk_num != 0` o `cd_start_disk != 0`), se rechaza (`TrailingBytesAfterEocd` / `UnsupportedMultiDisk`).
2. **Validación completa de `ZIP64 Locator` y `ZIP64 EOCD`:**
   * Si cualquier campo del EOCD estándar contiene centinela ZIP64 (`entries_on_disk == 0xffff`, `total_entries == 0xffff`, `cd_size == 0xffffffff` o `cd_offset == 0xffffffff`), o si en `eocd_offset - 20` aparece la firma `0x07064b50`, es **obligatoria** la cadena completa `ZIP64 EOCD -> ZIP64 Locator -> EOCD` (`MissingZip64Structures` si falta alguno).
   * En `ZIP64 Locator` (`20` bytes en `[locator_offset, eocd_offset)`): `z64_eocd_disk == 0` y `total_disks == 1`.
   * En `ZIP64 EOCD` (`[z64_eocd_offset, z64_eocd_offset + 12 + record_size)` con `record_size >= 44`): `disk_num == 0`, `cd_disk == 0`, `entries_on_disk == total_entries`, y contigüidad exacta `z64_eocd_end == locator_offset`.
   * **Coherencia EOCD <-> ZIP64 EOCD:** Todo campo del EOCD estándar que **no** tenga valor centinela (`0xffff` / `0xffffffff`) debe coincidir exactamente con el valor correspondiente de `ZIP64 EOCD` (`InconsistentZip64Eocd`).
3. **Campo Extra `0x0001` (ZIP64 Extended Information) por entrada:**
   * En `CDFH`, si `uncompressed_size == 0xffffffff`, `compressed_size == 0xffffffff`, `local_header_offset == 0xffffffff` o `disk_num_start == 0xffff`, se consume el bloque extra `0x0001` estrictamente en el orden definido por APPNOTE 4.5.3 únicamente para los campos cuyo valor estándar sea `0xffffffff`/`0xffff`, exigiendo que la longitud del bloque `0x0001` coincida exactamente con los bytes consumidos (`MalformedZip64Extra`).
   * En `LFH` (cuando el bit 3 no está activo y `compressed_size == 0xffffffff` o `uncompressed_size == 0xffffffff`), el bloque `0x0001` debe aportar **ambos** valores `u64` (`16` bytes: `uncompressed_size` seguido de `compressed_size`, conforme a APPNOTE 4.5.3).

### 2.2 Coherencia triple (`LFH` <-> `CDFH` <-> `Data Descriptor`) con y sin firma
Para cada entrada del Central Directory:
1. Se rechazan entradas cifradas (`gp_flags & 0x0001 != 0` $\rightarrow$ `UnsupportedEncryption`) y métodos de compresión distintos de `0` (`STORED`) y `8` (`DEFLATE`) (`UnsupportedCompressionMethod`).
2. Se exige igualdad exacta entre `LFH` y `CDFH` en: método de compresión, estado del bit 3 (`(lfh.gp_flags & 0x0008) == (cd.gp_flags & 0x0008)`) y bytes del nombre de archivo (`HeaderMismatch`).
3. **Caso sin Data Descriptor (`gp_flags & 0x0008 == 0`):**
   * `LFH` debe coincidir exactamente con `CDFH` en `crc32`, `compressed_size` y `uncompressed_size`.
   * El intervalo físico de la entrada es `[lfh_offset, payload_offset + cd_compressed_size)`.
4. **Caso con Data Descriptor (`gp_flags & 0x0008 != 0`):**
   * Conforme a APPNOTE 4.3.9, en `LFH` los campos `crc32`, `compressed_size` y `uncompressed_size` deben valer `0` (`HeaderMismatch` si contienen tamaños contradictorios distintos de cero).
   * Los datos comprimidos ocupan `[payload_offset, dd_offset)` donde `dd_offset = payload_offset + cd_compressed_size`.
   * El ancho de tamaños en el `Data Descriptor` es de **64 bits (`u64`)** (`16` bytes de tamaños + `4` de CRC = `20` bytes sin firma o `24` bytes con firma) si la entrada es ZIP64 (presencia de extra `0x0001` en `LFH` o `CDFH`, o tamaños `>= 0xffffffff`), y de **32 bits (`u32`)** (`12` bytes sin firma o `16` bytes con firma) en caso contrario.
   * **Resolución determinista con y sin firma `0x08074b50`:** Sea `next_boundary` el inicio de la siguiente estructura física ordenada en el archivo:
     * Si `bytes[dd_offset..dd_offset+4] == 0x08074b50`, caben los `24` o `16` bytes antes de `next_boundary`, y la tupla firmada `(dd_crc32, dd_comp, dd_uncomp)` coincide exactamente con `(cd_crc32, cd_comp, cd_uncomp)`, se acepta como Data Descriptor firmado (`dd_len = 24` o `16`).
     * En caso contrario (incluyendo el caso extremo legítimo donde un descriptor sin firma tenga `crc32 == 0x08074b50`), se evalúa el formato sin firma (`20` o `12` bytes antes de `next_boundary`): debe coincidir exactamente `(dd_crc32, dd_comp, dd_uncomp) == (cd_crc32, cd_comp, cd_uncomp)`; si no coincide, se aborta con **`DataDescriptorMismatch`**.
   * El intervalo físico de la entrada cubre el descriptor completo: `[lfh_offset, dd_offset + dd_len)`.

### 2.3 Validación de todos los intervalos físicos, rutas, `RECORD` y límites de memoria
1. **Partición física completa sin solapamientos:** Antes de descomprimir, `binvet-archive` reúne **todos** los intervalos físicos del archivo:
   * Cada entrada `i`: `[lfh_offset_i, entry_end_i)` (incluyendo `LFH`, nombre, extra, payload y `Data Descriptor` cuando aplique).
   * Central Directory: `[cd_offset, cd_offset + cd_size)` (verificando que los bytes exactos consumidos al iterar `total_entries` igualen `cd_size`).
   * Si es ZIP64: `ZIP64 EOCD` `[z64_eocd_offset, z64_eocd_end)` y `ZIP64 Locator` `[locator_offset, locator_offset + 20)`.
   * `EOCD`: `[eocd_offset, archive_len)`.
   Se ordenan por `start` en $O(N \log N)$ y se verifica `end_k <= start_{k+1}` para todo `k`, además de contigüidad estricta del tráiler (`cd_end == z64_eocd_offset` en ZIP64 o `cd_end == eocd_offset` en ZIP estándar). Cualquier solapamiento aborta con `OverlappingSpans`.
2. **Higiene de rutas y entradas duplicadas:**
   * Rechazo de nombres no-UTF8, caracteres de control o `\0`, `\`, rutas absolutas `/`, prefijos Windows (`C:`), segmentos `.`, `..`, segmentos vacíos (`a//b`) o longitud `> 1,024` bytes (`MalformedPath`).
   * `HashSet` de rutas normalizadas; cualquier colisión (incluidos pares archivo vs directorio `foo` / `foo/`) aborta con `DuplicateEntry`.
3. **Límites estrictos de memoria y descompresión incremental (Anti-OOM):**
   * Prohibido `Vec::with_capacity(uncompressed_size)` sobre metadatos no verificados.
   * Descompresión `DEFLATE` mediante `zlib-rs` en bloques fijos de **`64 KiB`**, aplicando en cada iteración:
     * `max_archive_bytes = 256 MiB` (`268,435,456` bytes)
     * `max_entries = 16,384`
     * `max_entry_uncompressed_bytes = 256 MiB` (`268,435,456` bytes)
     * `max_total_uncompressed_bytes = 512 MiB` (`536,870,912` bytes)
   * Nota técnica: no se aplica un corte arbitrario de ratio de compresión (ej. `50:1`) porque secciones `.bss`/tablas dispersas legítimas en `.so` superan ese ratio siendo pequeñas; los topes absolutos en bytes por entrada y por rueda acotan determinísticamente RAM y CPU sin falsos positivos.
   * Tras inflar, se verifica igualdad exacta `actual_len == cd_uncompressed_size` y `crc32_ieee(actual_bytes) == cd_crc32` (`CorruptPayload`).
4. **Coherencia con `.dist-info/RECORD`:** Se parsea `.dist-info/RECORD` validando hashes `sha256=<urlsafe-b64-nopad>` y tamaños de las entradas presentes; todo binario ELF en el ZIP ausente de `RECORD` produce `UNLISTED_BINARY_NOT_IN_RECORD`, y toda discrepancia de hash/tamaño respecto a `RECORD` produce `RECORD_HASH_MISMATCH`.

---

## 3. Especificación Endurecida del Parser ELF32/ELF64 (`binvet-elf`)

### 3.1 Numeración extendida gABI y desambiguación exacta de `e_shnum == 0`
`binvet-elf` implementa un parser seguro (`#![forbid(unsafe_code)]`, lecturas verificadas por cursor con `checked_add`/`checked_mul`) para `ELFCLASS32` y `ELFCLASS64` (`ELFDATA2LSB` y `ELFDATA2MSB`) con soporte completo de numeración extendida System V gABI:

1. **Desambiguación obligatoria de `e_shnum == 0` (`e_shoff == 0` vs `e_shoff != 0`):**
   * **Caso A (`e_shnum == 0 && e_shoff == 0` $\rightarrow$ `SectionHeaderMode::Sectionless`):** El binario carece genuinamente de tabla de secciones (ej. `sstrip` / `llvm-strip --strip-sections`). Si `e_phnum == PN_XNUM (0xffff)` o `e_shstrndx == SHN_XINDEX (0xffff)` mientras `e_shoff == 0`, se rechaza inmediatamente (`ExtendedHeaderWithoutShdrZero`) porque `shdr[0]` no existe. En caso válido, toda la superficie dinámica se extrae desde `PT_LOAD` + `PT_DYNAMIC`.
   * **Caso B (`e_shnum == 0 && e_shoff != 0` $\rightarrow$ Numeración extendida o cabecera anómala):** Nunca se trata silenciosamente como *sectionless*. `binvet-elf` lee obligatoriamente `shdr[0]` en `e_shoff`:
     * Si `e_shentsize < sizeof(Elf_Shdr)` o `e_shoff + e_shentsize > file_len` $\rightarrow$ `TruncatedExtendedShdrZero`.
     * Si `shdr[0].sh_type != SHT_NULL` $\rightarrow$ `InvalidShdrZeroType`.
     * Sea `ext_shnum = shdr[0].sh_size`: conforme a gABI, `e_shnum == 0` con `e_shoff != 0` solo es válido cuando `ext_shnum >= SHN_LORESERVE (0xff00 = 65,280)` (o cuando `shdr[0]` porta `PN_XNUM` teniendo `0` secciones reales, lo cual en objetos compartidos con secciones corruptas sigue siendo inválido si `0 < ext_shnum < SHN_LORESERVE` o `ext_shnum == 0 && e_phnum != PN_XNUM`). En concreto:
       * Si `ext_shnum >= SHN_LORESERVE` y `ext_shnum <= max_sections (131,072)` y `e_shoff + ext_shnum * e_shentsize <= file_len` $\rightarrow$ **`SectionHeaderMode::Extended(ext_shnum)`**.
       * Si `ext_shnum > max_sections` $\rightarrow$ `ResourceLimitExceeded`.
       * En cualquier otro subcaso (`ext_shnum < SHN_LORESERVE`, incluido `ext_shnum == 0` sin `PN_XNUM` válido) $\rightarrow$ rechazo explícito **`AnomalousZeroShnumNonZeroShoff`** (neutraliza ataques de *parser differential* donde `e_shnum` se pone a `0` dejando `e_shoff` apuntando a datos engañosos).
   * **Caso C (`e_shnum > 0`):** Si `e_shoff == 0` $\rightarrow$ `NonZeroShnumZeroShoff`. Si `e_shnum >= SHN_LORESERVE` (salvo `SHN_XINDEX` donde gABI usa `e_shnum == 0`), se valida rango `[e_shoff, e_shoff + e_shnum * e_shentsize) <= file_len` $\rightarrow$ **`SectionHeaderMode::Standard(e_shnum)`**.

2. **Conteo extendido de segmentos (`e_phnum == PN_XNUM = 0xffff`):**
   * Cuando `e_phnum == 0xffff`, el número real de entradas de Program Header se lee de **`shdr[0].sh_info`** (`u32`), exigiendo `e_shoff != 0`, `shdr[0].sh_type == SHT_NULL`, `shdr[0].sh_info >= PN_XNUM` (y `<= max_phdrs = 131,072`) y rango `[e_phoff, e_phoff + real_phnum * e_phentsize) <= file_len`.

3. **Índice extendido de tabla de nombres de sección (`e_shstrndx == SHN_XINDEX = 0xffff`):**
   * Cuando `e_shstrndx == 0xffff`, el índice real de `.shstrtab` se lee de **`shdr[0].sh_link`** (`u32`), exigiendo `0 < real_shstrndx < real_shnum` y `shdr[real_shstrndx].sh_type == SHT_STRTAB`.

4. **Índice extendido de sección por símbolo (`st_shndx == SHN_XINDEX = 0xffff` vía `SHT_SYMTAB_SHNDX`):**
   * Si un símbolo en `SHT_DYNSYM` tiene `st_shndx == SHN_XINDEX (0xffff)`, su índice real de sección `u32` se resuelve en la entrada paralela `sym_idx` de la sección `SHT_SYMTAB_SHNDX` (`0x12`) cuyo `sh_link` referencia a `SHT_DYNSYM`, validando `0 < real_shndx < real_shnum` (`MissingOrCorruptSymtabShndx` si falta la tabla o el índice es inválido).

### 3.2 Coherencia `SHT_*` vs `PT_DYNAMIC`, `.symver` y recorrido acotado
1. **Traducción virtual-a-archivo y consistencia cruzada:**
   * Los segmentos `PT_LOAD` (`p_filesz > 0`) se validan contra desbordamientos y solapamientos ambiguos de rangos virtuales `[p_vaddr, p_vaddr + p_filesz)`.
   * Siempre que exista `PT_DYNAMIC`, se extraen `DT_SONAME`, `DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, `DT_FLAGS`/`DT_FLAGS_1`, `DT_FILTER`/`DT_AUXILIARY`, `DT_SYMTAB`, `DT_SYMENT`, `DT_STRTAB`, `DT_STRSZ`, `DT_HASH`, `DT_GNU_HASH`, `DT_VERSYM`, `DT_VERNEED`/`DT_VERNEEDNUM` y `DT_VERDEF`/`DT_VERDEFNUM`.
   * En modo `Sectionless` (`e_shnum == 0 && e_shoff == 0`), la cardinalidad de `.dynsym` se determina de `DT_HASH` (`nchain`) y/o del recorrido seguro de buckets y cadenas de `DT_GNU_HASH`.
   * Cuando existen secciones (`Standard` o `Extended`), se exige coincidencia exacta entre los offsets de archivo resueltos por `PT_DYNAMIC` y los declarados en `SHT_DYNAMIC`, `SHT_DYNSYM`, `.dynstr`, `SHT_GNU_VERSYM`, `SHT_GNU_VERNEED` y `SHT_GNU_VERDEF` (`InconsistentSectionAndProgramHeaders` si divergen).
2. **Símbolos multi-versión y filtrado exacto:**
   * Clave compuesta `(name, version_tag, is_default_version)` diferenciando `@` (`hidden = false`, compatibilidad legada) de `@@` (`is_default = true`, bit `0x8000` ausente en `versym` cuando hay definición por defecto).
   * Exclusión de nodos ancla `SHN_ABS` (`st_size == 0`) cuyo nombre coincide con una versión definida en `SHT_GNU_VERDEF` (incluso cuando `GNU ld` les asigna `STT_OBJECT`).
   * Registro explícito de `STB_WEAK`, `STB_GNU_UNIQUE` y `VER_FLG_WEAK (0x2)` para evitar falsas alarmas de subida de piso `GLIBC`.
3. **Cotas anti-DoS:** Monotonicidad estricta hacia delante en `vn_next`, `vna_next`, `vd_next`, `vda_next`; cadenas `.dynstr` terminadas obligatoriamente en `\0` dentro de `DT_STRSZ`; topes `max_sections = 131,072`, `max_phdrs = 131,072`, `max_dynsyms = 2,000,000`, `max_version_entries = 65,536`.

---

## 4. Resolución de Dependencias y Políticas `manylinux` / `musllinux` (`binvet-policy`)

### 4.1 Reglas estáticas de `dl-load.c` dentro de un `.whl`
1. **Precedencia `DT_RUNPATH` sobre `DT_RPATH`:** Si un objeto ELF define `DT_RUNPATH`, su `DT_RPATH` se ignora por completo.
2. **Herencia transitiva asimétrica:** Los directorios de `DT_RPATH` (en ausencia de `DT_RUNPATH`) se heredan transitivamente al resolver hijos `DT_NEEDED`; los de `DT_RUNPATH` solo aplican a los `DT_NEEDED` directos del objeto que los declara (`BROKEN_TRANSITIVE_RUNPATH` si una librería hija carece de su propio `$ORIGIN` para cargar una nieta).
3. **`$ORIGIN`, segmentos vacíos y rutas absolutas:**
   * `$ORIGIN` / `${ORIGIN}` se expande al directorio relativo del objeto ELF importador dentro de la rueda. Si la normalización léxica de `..` escapa de la raíz del `.whl` $\rightarrow$ `WARN: ESCAPING_ORIGIN_RPATH`.
   * Cualquier segmento vacío en `:` (`""`, `:/a`, `/a:`, `a::b`) equivale a CWD (`.`) en `ld-linux.so` $\rightarrow$ `ERROR: INSECURE_CWD_RPATH_SEGMENT`.
   * Barra `/` dentro de `DT_NEEDED` $\rightarrow$ `ERROR: PATH_IN_DT_NEEDED`; ruta absoluta `/...` en `RPATH`/`RUNPATH` $\rightarrow$ `WARN: ABSOLUTE_BUILD_RPATH_LEAK`.
4. **Coincidencia exacta de nombre en el ZIP:** Dado que `pip`/`uv` no ejecutan `ldconfig` ni materializan symlinks portables en `.whl`, el archivo en el directorio resuelto debe llamarse literalmente igual que la cadena `DT_NEEDED` (`MISSING_EXACT_NEEDED_FILENAME` si solo existe `libfoo.so.1.2.3` para `DT_NEEDED = libfoo.so.1`) y compartir `(EI_CLASS, EI_DATA, e_machine)` (`ARCH_MISMATCH_IN_NEEDED`).

### 4.2 Taxonomía Honesta de Clasificación de Dependencias (Cero falsas garantías de runtime)
> [!WARNING]
> **Principio de honestidad estática:** Ningún analizador estático controla el entorno de ejecución final (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `dlopen`, restricciones SELinux o microarquitectura CPU). Por ello se eliminan por completo términos como `GUARANTEED_*` y se clasifican los resultados en cuatro categorías disjuntas y veraces:

| Categoría | Código en `binvet` | Significado Técnico Exacto |
| :--- | :--- | :--- |
| **1. Resolución estática comprobada** | `STATICALLY_RESOLVED_VENDORED` | Bajo las reglas estáticas de `RPATH`/`RUNPATH`/`$ORIGIN`, `DT_NEEDED` resuelve a un archivo exacto dentro del mismo `.whl`, de igual arquitectura ELF y que exporta todos los símbolos fuertes `SHN_UNDEF` requeridos. *(Acotado al grafo estático del paquete; no descarta overrides de entorno en runtime).* |
| **2. Cumplimiento de políticas** | `POLICY_COMPLIANT_SYSTEM` | `DT_NEEDED` pertenece a `lib_whitelist` de la política evaluada (`manylinux` o `musllinux`, más el cargador dinámico canónico `ld-linux*` / `ld64.so.*` / `ld-musl-*`), no importa símbolos en `blacklist` y sus requisitos `.gnu.version_r` cumplen el perfil. |
| **2b. Violación de política** | `POLICY_VIOLATION_FLOOR` / `POLICY_VIOLATION_BLACKLIST` | La librería está en `lib_whitelist`, pero exige versiones de símbolos superiores al perfil evaluado o importa símbolos privados prohibidos en `blacklist` (ej. internos de `libz.so.1`). |
| **3. Dependencias externas** | `DECLARED_ALLOWED_EXTERNAL` | Librería externa fuera de `lib_whitelist` autorizada explícitamente mediante `--allow-external` (ej. `libcuda.so.1`). |
| **3b. Dependencia externa no declarada** | `UNDECLARED_EXTERNAL_DEPENDENCY` | En ruedas `manylinux*`/`musllinux*`: `DT_NEEDED` externo no vendorizado, fuera de `lib_whitelist` y fuera de `--allow-external` (`ERROR`). |
| **3c. Externa asumida del host** | `HOST_ASSUMED_EXTERNAL` | En ruedas con tag genérico `linux_<arch>`: dependencia externa del sistema destino (`INFO`/`WARN`, ya que el paquete no reclama portabilidad PEP 600/656). |
| **4. Comportamiento desconocido en runtime** | `UNKNOWN_DYNAMIC_RPATH_TOKEN` / `UNKNOWN_DYNAMIC_FILTER` / `UNKNOWN_MUSL_SYMBOL_VERSION_FLOOR` / `RUNTIME_UNVERIFIABLE` | Tokens expandidos por kernel/glibc en ejecución (`$LIB`, `$PLATFORM`), filtros `DT_FILTER`/`DT_AUXILIARY`, versiones por símbolo en `musl` (ausencia de `SHT_GNU_VERNEED`), `dlopen`/`ctypes`, `LD_PRELOAD` e instrucciones ISA (`.text`). Siempre declarados explícitamente en el informe. |

### 4.3 Políticas `manylinux`, `musllinux` y `stable_abi`: Procedencia, Licencias y Actualización
1. **Catálogo de políticas soportadas y procedencia verificada:**
   * **`data/manylinux-policy.json` (PEP 600 / PEP 513 / PEP 571 / PEP 599):**
     * Perfiles soportados: `manylinux_2_5` (`manylinux1`), `manylinux_2_12` (`manylinux2010`), `manylinux_2_17` (`manylinux2014`), `manylinux_2_24`, `manylinux_2_26`, `manylinux_2_27`, `manylinux_2_28`, `manylinux_2_31`, `manylinux_2_34`, `manylinux_2_35`, `manylinux_2_36`, `manylinux_2_37`, `manylinux_2_38`, `manylinux_2_39`, `manylinux_2_40`, `manylinux_2_41` (+ perfil base `linux`), cubriendo `x86_64`, `i686`, `aarch64`, `armv7l`, `ppc64le`, `s390x`, `riscv64` y `loongarch64` según definición oficial.
     * Procedencia: `https://github.com/pypa/auditwheel` (`src/auditwheel/policy/manylinux-policy.json`), tag `6.8.2`, commit `26d25b5fa7fff2fe976a7c7c00423dcdc1334349`.
     * Licencia: **MIT License** (`Copyright (c) 2016 Robert T. McGibbon` y contribuidores PyPA).
   * **`data/musllinux-policy.json` (PEP 656):**
     * Perfiles soportados: `musllinux_1_1` y `musllinux_1_2` (+ perfil base `linux`), con traducción canónica de `libc.so` por arquitectura (`libc.musl-x86_64.so.1`, `libc.musl-x86.so.1`, `libc.musl-aarch64.so.1`, `libc.musl-s390x.so.1`, `libc.musl-ppc64le.so.1`, `libc.musl-armv7.so.1`, `libc.musl-riscv64.so.1`, `libc.musl-loongarch64.so.1`, aceptando también `libc.so` y `ld-musl-<arch>.so.1`) y validación de `blacklist` (`libz.so.1`).
     * Procedencia: `https://github.com/pypa/auditwheel` (`src/auditwheel/policy/musllinux-policy.json`), tag `6.8.2`, commit `26d25b5fa7fff2fe976a7c7c00423dcdc1334349`.
     * Licencia: **MIT License**.
   * **`data/cpython-stable-abi.json` (PEP 384 / PEP 652):**
     * Pisos soportados: `cp32` a `cp315` (incluyendo todos los símbolos exportados `function` y `data`, tanto públicos como `abi_only = true` invocados por macros como `_Py_BuildValue_SizeT`).
     * Procedencia: `https://github.com/python/cpython` (`Misc/stable_abi.toml`), tag `v3.15.2`, commit `5e58eaad7c58df58dfa8ea549c87996e01dd1077`.
     * Licencia: **PSF-2.0 (Python Software Foundation License Version 2)**.
   * Todas las atribuciones y textos legales de terceros se incluyen en `THIRD_PARTY_NOTICES.md` y los metadatos criptográficos en `data/PROVENANCE.json`.

2. **Procedimiento reproducible de actualización (`scripts/sync-policies.py`):**
   * Ubicación única y explícita: **`scripts/sync-policies.py`** (solo biblioteca estándar de Python 3.11+, cero dependencias externas, invocado manualmente por mantenedores al actualizar tags upstream: `python3 scripts/sync-policies.py --auditwheel-tag 6.8.2 --cpython-tag v3.15.2`, y verificable sin modificar archivos con `--check`).
   * El script descarga por HTTPS los artefactos fijados por tag/commit, normaliza determinísticamente el JSON (claves ordenadas, fin de línea `\n`), escribe `data/PROVENANCE.json` con URLs, tags, commit SHAs y digests `SHA-256` de entrada y salida, y una prueba unitaria en `binvet-policy` verifica en cada `cargo test` que los `SHA-256` reales de `data/*.json` coincidan con `data/PROVENANCE.json`.

3. **Distinción formal: Piso ABI Calculado vs. Tag Publicado en la Rueda:**
   `binvet` modela y reporta por separado dos magnitudes distintas:
   * **`declared_platform_tags` (`min_declared_floor`):** Tags declarados en el nombre del `.whl` y verificados contra `Tag:` en `.dist-info/WHEEL` (`WHEEL_TAG_METADATA_MISMATCH` si difieren). Es lo que leen `pip` y `uv` para decidir si instalan la rueda.
   * **`calculated_abi_floor`:** El perfil compatible más amplio (`manylinux_2_x`) calculado realmente a partir de las secciones ELF de todos los binarios de la rueda (ignorando imports `STB_WEAK` / `VER_FLG_WEAK`).
   * **Reglas derivadas de su comparación:**
     1. **`calculated_abi_floor > min_declared_floor` $\rightarrow$ `ERROR: TAG_EXCEEDS_CALCULATED_FLOOR` (Rueda rota en sí misma):** La rueda promete p. ej. `manylinux_2_17` pero requiere `GLIBC_2.27`; fallará al importarse en sistemas legítimos compatibles con el tag publicado. Falla incluso en `inspect` o `check` standalone sin versión base.
     2. **`calculated_abi_floor < min_declared_floor` $\rightarrow$ `INFO: CONSERVATIVE_DECLARED_TAG`:** Caso real observado en `pyzmq 27.0.0` (binarios compatibles desde `manylinux_2_26`, pero rueda etiquetada `manylinux_2_27.manylinux_2_28`). Es válida internamente, aunque restringe la instalación en `glibc 2.26`.
     3. **Comparación entre releases (`old -> new`):** Evalúa **ambos** ejes: `DECLARED_TAG_FLOOR_RAISED` (subió `min_declared_floor`, bloqueando `pip install` en distros antes soportadas) y `CALCULATED_ABI_FLOOR_RAISED` (subió `calculated_abi_floor` con identificación exacta del símbolo y binario causante, ej. `memfd_create@GLIBC_2.27` en `_cffi_backend.so`).

---

## 5. Comparación de Matriz, Perfiles de Reglas y CLI (`binvet-diff` y `binvet-cli`)

### 5.1 Matriz de release y perfiles binarios
* **Auditoría de matriz (`PEP 427` + `PEP 440`):** Cubre todas las ruedas de la release (incluyendo `win_*` y `macosx_*` a nivel de presencia de plataforma y versión mínima en el tag, marcando la inspección binaria interna no-ELF como `SKIPPED_NON_ELF_V01`). Implementa subsunción `abi3` (`cp312-abi3` cubre `cp312+`), cruce con `Requires-Python` (`INTENTIONAL_PYTHON_FLOOR_BUMP` vs `MISSING_WHEEL_FOR_SUPPORTED_PYTHON`) y agrupación multi-variante verificando `min_declared_floor(new) <= min_declared_floor(old)`.
* **Tres perfiles binarios deterministas:**
  1. `PythonExtension`: Exige preservación de `PyInit_<mod>` (salvo recubrimiento por `<mod>.py`), ignora eliminación de símbolos internos fugados (`__pyx_*`, `ffi_*` emitiendo `INFO: VISIBILITY_LEAK`), valida `abi3` contra `cpython-stable-abi.json` y audita pisos `manylinux`.
  2. `VendoredWheelLib`: Permite rotación de hashes `auditwheel` y cambios internos de `SONAME`/símbolos siempre que **todos** los consumidores ELF dentro de la misma rueda satisfagan sus `DT_NEEDED` y `SHN_UNDEF` fuertes contra la librería actualizada, auditando igualmente su contribución al piso de la rueda.
  3. `SharedLibrary` (`--mode shared-lib` o `.so` suelto): Trata como `ERROR` el cambio de `DT_SONAME` o la eliminación de cualquier símbolo definido `STB_GLOBAL` `(name, version_tag)` (`BREAKING_REMOVED_SYMBOL`), tratando eliminaciones de plantillas `STB_WEAK`/`STB_GNU_UNIQUE` como `INFO`.

### 5.2 Especificación Congelada del CLI (`binvet v0.1.0`)
```text
binvet check <PATHS>... [OPTIONS]
  <PATHS>...                        Rutas o directorios candidatos (ej. dist/ o libfoo_v2.so)
  --against <SOURCE>                Base: `pypi` (infiere nombre desde METADATA), `pypi:<pkg>`,
                                    `pypi:<pkg>@<ver>`, o ruta local `<dir_o_archivo>`
  --mode <auto|wheel|shared-lib>    Perfil de reglas [default: auto]
  --fail-on <POLICIES>              Políticas activas separadas por comas
                                    [default: matrix-drop,floor-bump,unvendored-dep,missing-pyinit,abi3-violation,soname-break,removed-export,broken-wheel]
  --allow-external <SONAME>...      Autoriza DT_NEEDED externos explícitos (ej. libcuda.so.1)
  --baseline-channel <stable|pre>   Canal de selección en PyPI [default: stable]
  --require-baseline                Falla si el paquete no tiene release previa en PyPI
  --index-url <URL>                 Índice PEP 691 alternativo [default: https://pypi.org/simple/]
  --cache-dir <DIR>                 Directorio de caché SHA-256 local
  --offline                         Usa exclusivamente caché local sin abrir sockets de red
  --max-download-bytes <BYTES>      Tope por rueda descargada [default: 268435456]
  --format <text|json|markdown|github>  Formato de salida en stdout [default: text]
  --json-out <FILE>                 Escribe adicionalmente el reporte JSON validado contra report-v1.json

binvet diff <OLD> <NEW> [--mode <auto|wheel|shared-lib>] [--allow-external <SONAME>...] [--format <text|json|markdown|github>] [--json-out <FILE>]
binvet inspect <ARTIFACT> [--allow-external <SONAME>...] [--format <text|json|markdown>] [--json-out <FILE>]
```
**Códigos de salida:** `0` = compatible / limpio; `1` = regresión o violación de política en `--fail-on`; `2` = error operacional, de red, corrupción ZIP/ELF o fallo de integridad `SHA-256`.

---

## 6. Arquitectura de CI Determinista y Criterios de Aceptación Medibles

### 6.1 Separación estricta de suites en CI (Cero dependencia de latencia de PyPI)
1. **Suite Determinista Offline (`cargo test --workspace` — obligatoria en cada commit/PR):**
   * Usa exclusivamente generadores binarios en memoria, fixtures locales reproducibles y un **servidor HTTP mock local** en loopback (`127.0.0.1:0`) para probar `binvet-pypi` (respuestas `PEP 691`, redirecciones, `yanked`, prereleases, corrupción de 1 bit en `SHA-256`, truncamientos, rechazo de `http://` remoto y límite `--max-download-bytes`).
   * **Cero tráfico hacia `pypi.org` o internet externo.** La latencia o disponibilidad de PyPI jamás afecta el resultado de aceptación.
2. **Job de Paridad con Oráculos Linux (`ubuntu-latest` con cachés Cargo/apt/pip):**
   * Compila fixtures C/C++ localmente (`gcc`, `g++`, `ld`, `patchelf`) y contrasta las salidas JSON de `binvet` frente a `GNU readelf`, `GNU nm`, `auditwheel` y `abidiff` sobre artefactos locales cacheados.
3. **Smoke Test Externo Aislado (Opcional / Manual `workflow_dispatch`, tests marcados `#[ignore = "live_network"]`):**
   * Verifica interoperabilidad TLS/HTTP real con `pypi.org` de forma separada, sin bloquear PRs por fallos transitorios de red externa.

### 6.2 Criterios de Aceptación Cuantitativos (`v0.1.0` Gate)

| Módulo / Crates | Criterio de Aceptación Medible y Reproducible |
| :--- | :--- |
| **M1. `binvet-archive`** | • **0 panics y RSS pico de proceso `<= 64 MiB`** sobre suite adversarial de `>= 25` archivos ZIP/ZIP64 (entradas duplicadas, intervalos solapados, ZIP64 EOCD/Locator truncados o incoherentes, Data Descriptors con y sin firma válidos y manipulados, bomba `4 GiB` declarada en LFH/CDFH, rutas `..` y binarios fuera de `RECORD`) + `100,000` iteraciones deterministas de mutación.<br>• Extracción idéntica (`SHA-256`) a `unzip` en el corpus local de ruedas reales. |
| **M2. `binvet-elf`** | • **0 panics** sobre suite adversarial ELF (truncamientos arbitrarios, `e_shnum=0 && e_shoff==0` vs `e_shnum=0 && e_shoff!=0` anómalo, numeración extendida `>= 65,280` secciones con `SHN_XINDEX` + `SHT_SYMTAB_SHNDX`, `PN_XNUM`, divergencia `SHT_*` vs `PT_DYNAMIC` y ciclos `vn_next=0`).<br>• **100% de coincidencia exacta** en `SONAME`, `DT_NEEDED`, `RPATH`/`RUNPATH`, símbolos definidos `(nombre, versión, default, bind, type)` y `.gnu.version_r` frente a **`GNU readelf 2.40` (`-d -V --dyn-syms -W`)** en el laboratorio Debian 12 y CI Linux. |
| **M3. `binvet-policy`** | • **100% de coincidencia en `calculated_abi_floor` (`manylinux_2_x`)** frente a **`auditwheel 6.8.2` (`auditwheel show`)** sobre las ruedas nativas reales del corpus (`MarkupSafe`, `cffi`, `pyzmq`, incluyendo `pyzmq 27.0.0 -> manylinux_2_26_x86_64` frente a tag declarado `2_27`).<br>• Verificación automática de `SHA-256` contra `data/PROVENANCE.json` y detección de `TAG_EXCEEDS_CALCULATED_FLOOR`, `BROKEN_TRANSITIVE_RUNPATH`, `INSECURE_CWD_RPATH_SEGMENT`, `MISSING_EXACT_NEEDED_FILENAME`, violación `abi3` y `blacklist` de `musllinux`/`manylinux`. |
| **M4. `binvet-diff`** | • **0 falsos positivos `BREAKING`** en upgrades compatibles reales del corpus (`MarkupSafe 2.1.5 -> 3.0.0`, `3.0.3 -> 3.0.4`, `cffi 2.0.0b1 -> 2.0.0`, reorganización Cython cubierta por `.py`).<br>• **100% de detección (`exit 1`)** en regresiones reales y controladas: `cffi 1.17.1 -> 2.0.0b1` (`memfd_create@GLIBC_2.27`), `pyzmq 26.4.0 -> 27.0.0` (subida de piso declarado `2_17 -> 2_27` y calculado `2_17 -> 2_26`), borrado de `api_calc@LIB_1.0` en `shared-lib` y caída de rueda de plataforma en matriz. |
| **M5. `binvet-pypi`** | • **100% de rechazo (`exit 2`)** en servidor mock loopback ante: alteración de 1 bit en `SHA-256`, ausencia de `sha256`, truncamiento respecto a `size`, downgrade a `http://` no-loopback y exceso de `--max-download-bytes`; exclusión verificada de releases `yanked` y funcionamiento completo en modo `--offline` sobre caché pre-poblada. |
| **M6. `binvet-cli`, Rendimiento y Action** | • Validación del output JSON contra `schema/report-v1.json`.<br>• **Rendimiento local reproducible (sin red):** Comparación `binvet diff` / `binvet check --against <local_dir>` de dos ruedas nativas multi-librería (`<= 10 MiB` comprimidos, `<= 10` objetos ELF) completada en **`<= 1,500 ms`** en runner estándar de 2 vCPU con incremento de memoria **`<= 64 MiB`**.<br>• Dogfooding real de `action.yml` en `.github/workflows/ci.yml` (`ubuntu-latest`, `windows-latest`, `macos-latest`) contra directorios locales sin red externa. |

---

## 7. Auditoría de Consistencia Arquitectónica y Estructura Definitiva

### 7.1 Resolución explícita de inconsistencias detectadas
1. **Eliminación de la referencia fantasma a `binvet-core`:** No existe ningún crate llamado `binvet-core`. Las directivas de seguridad y calidad (`unsafe_code = "forbid"` y prohibición por `clippy` de `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` y `exit`) se declaran centralizadamente en `[workspace.lints]` dentro del `Cargo.toml` raíz y son heredadas obligatoriamente (`[lints] workspace = true`) por **los seis crates del workspace**, autorizando `#[allow(clippy::exit)]` exclusivamente en `fn main()` de `binvet-cli` para devolver los códigos `0`, `1` y `2`.
2. **Ubicación canónica de scripts y procedencia de políticas:** El script reproducible de sincronización de políticas se ubica en **`scripts/sync-policies.py`**, respaldado por **`data/PROVENANCE.json`** (validado por tests unitarios) y **`THIRD_PARTY_NOTICES.md`** en la raíz del repositorio.

### 7.2 Árbol Congelado del Repositorio (`LordMoon17/binvet`)
```text
binvet/
├── Cargo.toml                     # Workspace de 6 crates + [workspace.lints] estrictos
├── Cargo.lock                     # Versiones exactas reproducibles para el binario CLI
├── LICENSE-MIT                    # Licencia MIT
├── LICENSE-APACHE                 # Licencia Apache-2.0
├── THIRD_PARTY_NOTICES.md         # Licencias y atribuciones de datos embebidos (MIT PyPA / PSF-2.0 CPython)
├── README.md                      # Guía de uso, garantías reales vs límites estáticos y CI
├── CONTRIBUTING.md                # Arquitectura modular, ejecución de tests y sincronización de políticas
├── SECURITY.md                    # Modelo de amenazas de parsers y reporte responsable
├── action.yml                     # GitHub Action composite zero-config
├── docs/
│   └── ARCHITECTURE.md            # Especificación técnica congelada en el propio repositorio
├── scripts/
│   └── sync-policies.py           # Actualizador determinista de políticas PyPA y CPython (stdlib pura)
├── schema/
│   └── report-v1.json             # JSON Schema formal del reporte estructurado v1
├── data/
│   ├── PROVENANCE.json            # Tags, commit SHAs y SHA-256 verificados en cargo test
│   ├── manylinux-policy.json      # Políticas oficiales PEP 600 (pypa/auditwheel@6.8.2, MIT)
│   ├── musllinux-policy.json      # Políticas oficiales PEP 656 (pypa/auditwheel@6.8.2, MIT)
│   └── cpython-stable-abi.json    # Símbolos PEP 384 cp32..cp315 (python/cpython@v3.15.2, PSF-2.0)
├── crates/
│   ├── binvet-archive/            # Lector ZIP/ZIP64 endurecido, Data Descriptors, intervalos y RECORD
│   ├── binvet-elf/                # Parser ELF32/ELF64 (SHN_XINDEX, PN_XNUM, PT_DYNAMIC <-> SHT_*, .symver)
│   ├── binvet-policy/             # Reglas dl-load.c, taxonomía honesta, manylinux/musllinux y abi3
│   ├── binvet-diff/               # Matriz PEP 427/440, pisos declarado vs calculado y 3 perfiles ABI
│   ├── binvet-pypi/               # Cliente PEP 691 HTTPS rustls + barrera SHA-256 + caché + --offline
│   └── binvet-cli/                # Binario `binvet` (check, diff, inspect; text/json/markdown/github)
└── .github/
    └── workflows/
        ├── ci.yml                 # Clippy + Tests offline + Paridad Linux GNU/auditwheel + Dogfood Action
        └── security-fuzz.yml      # Campaña extendida de tests de mutación adversarial ZIP/ELF
```

### 7.3 Grafo de Crates y Justificación Estricta de Dependencias

```mermaid
flowchart TD
    CLI["binvet-cli"] --> DIFF["binvet-diff"]
    CLI --> PYPI["binvet-pypi"]
    DIFF --> POL["binvet-policy"]
    POL --> ARC["binvet-archive"]
    POL --> ELF["binvet-elf"]
```

| Dependencia Externa | Crates Consumidores | Licencia | Justificación Técnica |
| :--- | :--- | :--- | :--- |
| `zlib-rs` (`0.6`) | `binvet-archive` | `Zlib` | Inflado `DEFLATE` incremental en memoria segura (bloques `64 KiB`) sin código C ni `unsafe` en nuestro workspace. |
| `sha2` (`0.10`/`0.11`) | `binvet-archive`, `binvet-pypi`, `binvet-policy` (test) | `MIT OR Apache-2.0` | Verificación `SHA-256` de paquetes completos, entradas `RECORD` y `data/PROVENANCE.json`. |
| `serde` (`1.0`) | Todos los crates | `MIT OR Apache-2.0` | Serialización tipada de reportes, políticas y metadatos `PEP 691`. |
| `serde_json` (`1.0`) | `binvet-policy`, `binvet-pypi`, `binvet-cli` | `MIT OR Apache-2.0` | Lectura de `manylinux`/`musllinux`/`stable_abi`/`PEP 691` y emisión del reporte JSON v1. |
| `thiserror` (`2.0`) | `binvet-archive`, `binvet-elf`, `binvet-policy`, `binvet-diff`, `binvet-pypi` | `MIT OR Apache-2.0` | Errores estructurados por dominio sin `unwrap`/`panic`. |
| `ureq` + `rustls` + `webpki-roots` | `binvet-pypi` | `MIT OR Apache-2.0` | Cliente HTTPS síncrono mínimo sin OpenSSL ni runtime asíncrono pesado (`tokio`). |
| `clap` (`4.6`, `derive`) | `binvet-cli` | `MIT OR Apache-2.0` | Parseo declarativo y ayuda auto-documentada de subcomandos CLI. |
| `anyhow` (`1.0`) | `binvet-cli` | `MIT OR Apache-2.0` | Contexto ergonómico en la capa final del ejecutable CLI. |
| `tempfile` / `object` *(solo `dev-dependencies`)* | Tests de integración y paridad | `MIT OR Apache-2.0` | Directorios efímeros en tests y oráculo diferencial secundario para `binvet-elf`. |

*(Nota deliberada de diseño: `binvet-elf`, `CRC-32` IEEE y el decodificador `urlsafe-base64-nopad` de `RECORD` se implementan directamente en Rust seguro dentro del workspace para mantener control absoluto sobre casos límite `SHN_XINDEX`/`PN_XNUM`/`e_shnum=0` y evitar dependencias transitivas superfluas).*
