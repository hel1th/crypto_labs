using System.Numerics;
using CryptoLab1.Core;
using CryptoLab3;

var field = new BinaryPolynomialService();
Console.WriteLine($"Неприводимых модулей: {field.GetIrreducibleModuli().Count}");
Console.WriteLine($"57 + 83 = {BinaryPolynomialService.Add(0x57, 0x83):X2}; 57 × 13 = {field.Multiply(0x57, 0x13, 0x1B):X2} (hex)");
Console.WriteLine($"Обратный к 53: {field.Inverse(0x53, 0x1B):X2}");
Console.WriteLine($"Множители x^8 + x^2 + 1 (битовые маски): {string.Join(" × ", BinaryPolynomialService.Factorize(new BigInteger(0x105)))}");
try
{
    field.Multiply(1, 2, 0);
}
catch (ArgumentException error)
{
    Console.WriteLine(error.Message);
}

var random = new Random(42);
var data = new byte[173];
random.NextBytes(data);
data[^1] = 0;
int[] sizes = [16, 24, 32];
byte[] moduli = [0x1B, 0x1D, 0x2B];
var paddings = Enum.GetValues<PaddingMode>();
foreach (var mode in Enum.GetValues<CipherMode>())
{
    int index = (int)mode;
    int blockSize = sizes[index % sizes.Length];
    int keySize = sizes[(index + 1) % sizes.Length];
    byte modulus = moduli[index % moduli.Length];
    var padding = paddings[index % paddings.Length];
    var context = MakeContext(blockSize, keySize, modulus, mode, padding);
    var encrypted = context.Encrypt(data);
    var restored = context.Decrypt(encrypted);
    
    Check(data, restored);
    Console.WriteLine($"Массив: {mode}, {padding}, блок {blockSize * 8}, ключ {keySize * 8}, модуль {modulus:X2} — совпал");
}

var temp = Directory.CreateTempSubdirectory("CryptoLab3-");
try
{
    string text = Path.Combine(temp.FullName, "sample.txt");
    string binary = Path.Combine(temp.FullName, "sample.bin");
    await File.WriteAllTextAsync(text, "Проверка шифрования файла AES.");
    await File.WriteAllBytesAsync(binary, data);
    foreach (string source in new[] { text, binary }.Concat(args))
    {
        bool isText = Path.GetExtension(source).Equals(".txt", StringComparison.OrdinalIgnoreCase);
        var context = isText
            ? MakeContext(24, 32, 0x1D, CipherMode.CBC, PaddingMode.Pkcs7)
            : MakeContext(32, 16, 0x1B, CipherMode.CTR, PaddingMode.AnsiX923);
        string encrypted = Path.Combine(temp.FullName, "encrypted");
        string restored = Path.Combine(temp.FullName, "restored");
        await context.EncryptFileAsync(source, encrypted, CancellationToken.None);
        await context.DecryptFileAsync(encrypted, restored, CancellationToken.None);
        await CheckFiles(source, restored);
        Console.WriteLine($"{Path.GetFileName(source)}: {context.Mode}, {context.PaddingMode}, " +
            (isText ? "блок 192, ключ 256, модуль 1D" : "блок 256, ключ 128, модуль 1B") + " — совпал");
    }
}
finally
{
    temp.Delete(true);
}

CryptoContext MakeContext(int blockSize, int keySize, byte modulus, CipherMode mode, PaddingMode padding)
{
    var key = new byte[keySize];
    random.NextBytes(key);
    return new CryptoContext(new RijndaelCipher(blockSize, modulus), key, mode, padding);
}

static async Task CheckFiles(string source, string restored)
{
    await using var a = File.OpenRead(source);
    await using var b = File.OpenRead(restored);
    if (a.Length != b.Length)
        throw new InvalidDataException("Размеры файлов отличаются.");

    var left = new byte[65536];
    var right = new byte[left.Length];
    int count;
    while ((count = await a.ReadAsync(left)) > 0)
    {
        await b.ReadExactlyAsync(right.AsMemory(0, count));
        if (!left.AsSpan(0, count).SequenceEqual(right.AsSpan(0, count)))
            throw new InvalidDataException("Содержимое файлов отличается.");
    }
}

static void Check(byte[] expected, byte[] actual)
{
    if (!expected.SequenceEqual(actual))
        throw new InvalidDataException("Расшифрованные данные отличаются.");
}

