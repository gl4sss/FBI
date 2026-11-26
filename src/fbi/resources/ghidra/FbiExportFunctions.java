// FBI의 네이티브 추출 보조 스크립트. Ghidra를 화면 없이(analyzeHeadless) 실행할 때 쓴다.
//
//   analyzeHeadless <프로젝트 폴더> <이름> -import <바이너리> -scriptPath <이 폴더>
//       -postScript FbiExportFunctions.java <출력.jsonl> -deleteProject
//
// 출력 형식은 IDA용 스크립트(export_functions.py)와 같다. 첫 줄에 바이너리의 정보를,
// 그다음 줄부터 함수 하나에 한 줄씩 쓴다. 디컴파일에 실패한 함수는 디스어셈블리를 대신 싣는다.
import com.google.gson.Gson;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.database.mem.AddressSourceInfo;
import java.io.BufferedWriter;
import java.io.OutputStreamWriter;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

public class FbiExportFunctions extends GhidraScript {
    private static final int DECOMPILE_SECONDS = 120;

    private String disassembly(Function fn) {
        StringBuilder text = new StringBuilder();
        CodeUnitIterator units = currentProgram.getListing().getCodeUnits(fn.getBody(), true);
        while (units.hasNext()) {
            CodeUnit unit = units.next();
            text.append(String.format("%08X  %s%n", unit.getAddress().getOffset(), unit.toString()));
        }
        return text.toString();
    }

    private long fileOffset(Address address) {
        try {
            AddressSourceInfo info = currentProgram.getMemory().getAddressSourceInfo(address);
            return info == null ? -1 : info.getFileOffset();
        } catch (Exception e) {
            return -1;
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: FbiExportFunctions.java <output.jsonl>");
        }
        Gson gson = new Gson();
        DecompInterface decompiler = new DecompInterface();
        boolean opened = decompiler.openProgram(currentProgram);
        int count = 0;
        int failed = 0;
        try (BufferedWriter out = new BufferedWriter(new OutputStreamWriter(
                new FileOutputStream(args[0]), StandardCharsets.UTF_8))) {
            Map<String, Object> header = new LinkedHashMap<>();
            header.put("backend", "ghidra");
            header.put("backend_version", getGhidraVersion());
            header.put("input_sha256", currentProgram.getExecutableSHA256());
            header.put("format", currentProgram.getExecutableFormat());
            header.put("processor", currentProgram.getLanguageID().getIdAsString());
            header.put("image_base", currentProgram.getImageBase().getOffset());
            header.put("hexrays", opened);
            out.write(gson.toJson(header));
            out.newLine();
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext() && !monitor.isCancelled()) {
                Function fn = functions.next();
                if (fn.isExternal()) {
                    continue;
                }
                Address entry = fn.getEntryPoint();
                MemoryBlock block = currentProgram.getMemory().getBlock(entry);
                Map<String, Object> record = new LinkedHashMap<>();
                record.put("name", fn.getName());
                record.put("full_name", null);
                record.put("signature", null);
                record.put("va", entry.getOffset());
                record.put("file_offset", fileOffset(entry));
                record.put("size", fn.getBody().getNumAddresses());
                record.put("segment", block == null ? null : block.getName());
                record.put("thunk", fn.isThunk());
                record.put("library", false);
                String code = null;
                String error = null;
                if (opened) {
                    DecompileResults result =
                        decompiler.decompileFunction(fn, DECOMPILE_SECONDS, monitor);
                    if (result != null && result.decompileCompleted()
                            && result.getDecompiledFunction() != null) {
                        code = result.getDecompiledFunction().getC();
                    } else {
                        error = result == null ? "decompile returned null" : result.getErrorMessage();
                    }
                } else {
                    error = "이 프로세서에는 디컴파일러를 쓸 수 없다";
                }
                if (code == null) {
                    if (error == null || error.isEmpty()) {
                        error = "디컴파일 실패";
                    }
                    code = disassembly(fn);
                    failed++;
                }
                record.put("code", code);
                record.put("error", error);
                out.write(gson.toJson(record));
                out.newLine();
                count++;
            }
        } finally {
            decompiler.dispose();
        }
        println("functions=" + count + " failed=" + failed);
    }
}
