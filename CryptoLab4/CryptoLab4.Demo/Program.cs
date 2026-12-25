using System.Diagnostics;
using System.Numerics;
using CryptoLab1.Core;
using CryptoLab1.Des;
using CryptoLab3;
using CryptoLab4;

if (args.Length > 0)
{
    if (args[0] == "bob")
        Exchange(Console.In, Console.Out);
    else
        Console.WriteLine(string.Join(" ", PrimitiveRoots.FindAll(int.Parse(args[0]))));
    return;
}

long total = 0;
for (int n = 2; n <= 100000; n++)
    total += PrimitiveRoots.FindAll(n).Count();
Console.WriteLine($"Всего корней: {total}");

using var bob = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "bob")
{
    RedirectStandardInput = true,
    RedirectStandardOutput = true
})!;

Exchange(bob.StandardOutput, bob.StandardInput);
bob.WaitForExit();
Console.WriteLine(bob.ExitCode == 0 ? "DES и Rijndael OK" : "Ошибка");

static void Exchange(TextReader input, TextWriter output)
{
    ISymmetricCipher[] ciphers = { DesCipherFactory.Create(), new RijndaelCipher(16) };
    foreach (var cipher in ciphers)
    {
        var dh = new DiffieHellman();
        output.WriteLine(dh.PublicKey);
        var key = BigInteger.Parse(input.ReadLine()!);
        cipher.SetKey(dh.GetKey(key, cipher.BlockSizeBytes));

        var block = new byte[cipher.BlockSizeBytes];
        string result = Convert.ToHexString(cipher.Encrypt(block));
        output.WriteLine(result);
        if (input.ReadLine() != result)
            throw new Exception("Блоки не совпали");
    }
}
