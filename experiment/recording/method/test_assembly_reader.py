"""Regression cases for GNU Intel assembly returned through both prompt interfaces."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent / 'harness'))
import assembly
import bench


def render(body, scalar=False):
    contract = {'functions': {'fn': {'symbol': 'routine', 'hidden': False}}, 'imports': []}
    return assembly.replacement_source(body, 'fn', contract,
                                       allowed_ops=bench.permitted({'isa': 'scalar'} if scalar else {}))


class AssemblyReaderTest(unittest.TestCase):
    def test_stack_note_at_either_end(self):
        note = '.section .note.GNU-stack,"",@progbits'
        base = 'fn:\nret\n'
        self.assertEqual(render(note + '\n.text\n' + base), render('.text\n' + base))
        self.assertEqual(render(base + note + '\n'), render(base))

    def test_stack_note_must_be_empty_and_nonexecutable(self):
        for unit in ('fn:\nret\n.section .note.GNU-stack,"x",@progbits',
                     'fn:\nret\n.section .note.GNU-stack,"",@progbits\n.byte 1'):
            with self.assertRaises(ValueError):
                render(unit)

    def test_numeric_table_expressions(self):
        body = 'fn:\nret\n.section .rodata\n.Ldata:\n.quad (1 | (2 << 10)), -0x1, 8 + 4'
        self.assertIn('.quad (1 | (2 << 10)), -0x1, 8 + 4', render(body))
        for value in ('missing_name', '1; .text', '1 /*', '*/1', '1,,2'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                render('fn:\nret\n.section .rodata\n.quad ' + value)

    def test_repeat_prefix_checks_the_full_instruction(self):
        for scalar in (False, True):
            for insn in ('rep stosd', 'rep stosq', 'rep movsb', 'repne scasw'):
                with self.subTest(insn=insn):
                    self.assertIn(insn, render('fn:\n' + insn + '\nret', scalar))
            for text in ('rep ret', 'rep', 'repe movsb'):
                with self.subTest(text=text), self.assertRaises(ValueError):
                    render('fn:\n' + text + '\nret', scalar)


if __name__ == '__main__':
    unittest.main()
