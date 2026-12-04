namespace CryptoLab3;

public sealed partial class BinaryPolynomialService
{
    public static byte Add(byte left, byte right)
    {
        return (byte)(left ^ right);
    }


    public byte Multiply(byte a, byte b, byte modulus)
    {
        ValidateModulus(modulus);
        return MultiplyReduced(a, b, modulus);
    }

    internal void ValidateModulus(byte modulus)
    {
        if (!IsIrreducible(modulus))
            throw new ArgumentException("Модуль приводим.", nameof(modulus));
    }

    internal static byte MultiplyReduced(byte a, byte b, byte modulus)
    {
        byte product = 0;
        while (b != 0)
        {
            if ((b & 1) != 0)
                product ^= a;
            bool reduce = (a & 0x80) != 0;
            a = (byte)(a << 1);
            if (reduce)
                a ^= modulus;
            b >>= 1;
        }
        return product;
    }

    public byte Inverse(byte value, byte modulus)
    {
        ValidateModulus(modulus);
        if (value == 0)
            throw new ArgumentException("У нуля нет обратного элемента.", nameof(value));

        byte result = 1;
        for (int exponent = 254; exponent > 0; exponent >>= 1)
        {
            if ((exponent & 1) != 0)
                result = MultiplyReduced(result, value, modulus);
            value = MultiplyReduced(value, value, modulus);
        }
        return result;
    }

    public static bool IsIrreducible(byte modulus)
    {
        int polynomial = 0x100 | modulus;
        // У полинома степени 8 делитель не выше 4
        for (int degree = 1; degree <= 4; degree++)
        {
            int leadingBit = 1 << degree;
            for (int divisor = leadingBit; divisor < 2 * leadingBit; divisor++)
            {
                int remainder = polynomial;
                for (int shift = 8 - degree; shift >= 0; shift--)
                {
                    if ((remainder & (leadingBit << shift)) != 0)
                        remainder ^= divisor << shift;
                }

                if (remainder == 0)
                    return false;
            }
        }

        return true;
    }

    public IReadOnlyList<byte> GetIrreducibleModuli()
    {
        var moduli = new List<byte>();
        for (int i = 0; i <= byte.MaxValue; i++)
        {
            if (IsIrreducible((byte)i))
                moduli.Add((byte)i);
        }

        return moduli;
    }
}

