"""Banner art. Generated, do not edit by hand.

The FuzzBucket logo (goblin at a laptop flicking bugs into a bucket, above the bracketed
FuzzBucket wordmark) is a dot-grid drawing, converted dot for dot to braille: each braille
cell is 2 dots wide and 4 tall, so the drawing keeps its shape in a terminal.
BANNER_COLOURS says what colour each cell is: g green, a amber."""

BANNER_WIDTH = 92

BANNER = [
    '                            ⣀⣤⣶⣶⣤⣀⡀',
    '                  ⡀      ⢠⠴⠛⢙⡭⠟⣻⣿⣿⣿⣿⣿⣶⣶⣄',
    '                  ⠘⣷⣦⣀⡀ ⠐⠋  ⢘⣰⣾⠟⢋⣩⣷⣶⣿⣿⣿⣿⣿⢦⡀',
    '                   ⠈⢷⣝⠛⠷⣶⣤⣀⠠⠟⠉⣠⠞⠛⢋⣩⣵⣶⣿⡿⠿⠿⢿⣷⣆   ⢀⡀',
    '                    ⢀⡹⣿⣦⢀⣉⠻⢷⣦⠈⣁⣴⣿⡿⠟⠛⠉ ⣤⣤⣤⡀ ⠹⣧⡴⢖⠏',
    '                   ⣰⠞⠓⠘⢿⣞⢇ ⠈⢟⣴⡿⢏⣁⣀⡐⠛⠿⣿⣮⣿⣿⣷⣦ ⠹⣼⠁         ⢀⣀⣀',
    '                 ⢠⠞     ⠉⠻⢷⡆⣾⡟⠁⣀⠈⡏⠉⠛⠓⢶⣬⣭⣭⠤⠤⢤⢀⠇   ⣀⣠⠤⠌⠉⣉⣁⣀⡀⠙⠛ ⢀⣀⡀',
    '                 ⠸⡄ ⢠⣶⠿⢿⣦⣄ ⣼⡟ ⢾⡿⣧⣝⠦⠤⠴⢋⣴⣤⡃⣀⡠⠋  ⣀⡤ ⠉⢠⡴⠶⠦  ⠉ ⠛⠛⠃⠦⣄⠙⠆⢀⣀⣀',
    '                 ⢀⣤⣤⣯⣴⣶⣦⣌⡙⢧⡙⣶⣄⠈⠳⣿⣭⡻⣿⣧⡙⠻⢿⣿⡄   ⠰⠏ ⠾⠋ ⠁   ⠈⠉⠛⠉⠐⠲⣄⠘⠆⠰⣆⡀⠈⠛⢶⡄',
    '               ⣠⣶⠿⠛⠋⢉⣉⡉⠙⠛⠻⢷⣅ ⠙⢧⡀⠈⠻⣷⣦⣭⡽⠃ ⠈⠇⢠⡾⠙⠛⠛⠛⠛⠛⠛⠛⠛⠛⠛⣻⠄   ⢀⣈⡃⢸⡆⢉⡁⣀⣀⣀⢻⡆⣀',
    '             ⢀⡞⠉⢀⣀⣾⣾⡿⢿⣿⡿⡷⠖ ⣙⠳⣤⣈⠳⣠⢤⡀⠙⠋⣠⡾⠷⣄⢠⡿  ⢀ ⢧⣠⣤⡜⢀  ⢰⡟   ⢰⣿⣥⣄⣀⣁⣘⣃⣀⣀⣀⡜⣣⣬⣷',
    '             ⠘⢀⣴⡿⣿⠏⢁⣴⣶⣄⠉⠁⣠⠿⠛⠛⠦⠙⠛⠁⢀⣛⣀⠚⠁⡔⠛⢂⣿⠁  ⢈⣓⣾⣿⣿⣒⠋ ⢠⡿    ⠈⢯⣍⠛⠛⠛⢛⠛⠛⡛⠛⠛⢋⣭⠏',
    '            ⢀⣴⡿⠛ ⡇ ⣼⡿⣋⣭⢥⣤⡅⣀⣤⢀⣠⣴⣶⣿⣟⡻⣿⡻⣦  ⣾⠃  ⠘⣩⠞⣿⣿⠿⡍⠛ ⡼⠁     ⢸⣿⡿ ⢠⣘⣶⣾⣡⠄⢀⣿⡿',
    '           ⢠⡿⠋ ⣀⡄  ⣿⣿⣿⢃⡾⢱⣾⣿⢱⡿⠿⠟⠃ ⠙⢷⠘⢷⠹⠃⣼⠏    ⠉    ⠁ ⣸⠃       ⢿⣿ ⡴⣺⣿⡿⡒⠆⢰⣿⡇',
    ' ⢀⣀⣀⣀⣀⡀    ⡏ ⢠⡞⠋⡇⢀⣀⣈⣉⣉⣘⡃⣨⣬⣥⣬⣤⣤⣼⣋⣉⣉⣉⣉⣉⣉⣁⣛⣈⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣩⡟⠠⠤⠤⣤⣀⣀⣀⣀⢸⣿⣅ ⠃⠈ ⠘⢀⣼⣿⢁⣀⣀          ⢀⣀⣀⣀⣀⡀',
    '⢰⡟⠉⠉⠉⠁ ⣀⣀⣀⣀⣀⣀⣈⣀                        ⢀⣀⣀⣀⣀⣀⣀⡀               ⠈⠉⠉⠉⣉⣉⡉⠉⠉               ⠈⠉⠉⠙⣻⡆',
    '⢸⡇    ⣼⣿⣿⡿⠿⠿⠿⠿⠇                       ⢀⣿⣿⣿⠿⠿⣿⣿⣿⡄                 ⢰⣿⣿⠇              ⣼⣿⣿⠂   ⢿⠇',
    '     ⢰⣿⣿⣯⣀⣀⣀⡀ ⣼⣿⣿⠁ ⢰⣿⣿⠇⣾⣿⣿⣿⣿⣿⣿⢣⣿⣿⣿⣿⣿⣿⡟⣼⣿⣿⣅⣀⣀⣼⣿⡿⠁⣾⣿⡿  ⣸⣿⣿⠇⣴⣾⣿⣿⣿⣿⣷⠄⣿⣿⡿ ⣠⣾⣿⠟⢃⣴⣾⣿⣿⣿⣿⣷⣠⣿⣿⣿⣿⣿⠇',
    '     ⣾⣿⣿⣿⣿⣿⣿⠃⢰⣿⣿⠇ ⢀⣿⣿⡟  ⢀⣴⣿⣿⠟⠁  ⣠⣾⣿⠿⠋⢠⣿⣿⣿⣿⣿⣿⣿⣿⡀⢸⣿⣿⠇ ⢀⣿⣿⡟⢸⣿⣿⠁ ⠈⠛⠛⢸⣿⣿⣧⣾⣿⠟⠁⢀⣾⣿⣿⣀⣀⣽⣿⣿ ⣸⣿⣿⠃',
    '    ⢰⣿⣿⡏    ⢀⣿⣿⣟  ⣼⣿⣿⠁⣠⣴⣿⣿⠋  ⢀⣤⣾⣿⡟⠁  ⣼⣿⣿⠁  ⣸⣿⣿⠇⣿⣿⣿  ⣼⣿⣿⠃⣿⣿⡏ ⢀⣀⣀⢀⣿⣿⡿⢿⣿⣿⣆ ⢸⣿⣿⡟⠛⠛⠛⠛⠃⢀⣿⣿⡏',
    '⢸⡇  ⣾⣿⡿     ⠸⣿⣿⣿⣿⣿⣿⣿⡏⣼⣿⣿⣿⣿⣿⣿⣧⣿⣿⣿⣿⣿⣿⣿⢣⣿⣿⣿⣿⣿⣿⣿⡿⠋ ⢿⣿⣿⣿⣿⣿⣿⠋⠈⢿⣿⣿⣿⣿⣿⠟⢸⣿⣿⠃ ⠻⣿⣿⣧⠘⢿⣿⣿⣶⣾⣿⡟ ⠘⣿⣿⣿⣿    ⣾⡇',
    '⠘⢷⣤⣤⣤⣄                                                                                ⣠⣤⣤⣤⡿⠃',
]

BANNER_COLOURS = [
    '                            ggggggg',
    '                  g      ggggggggggggggg',
    '                  ggggg gg  ggggggggggggggg',
    '                   ggggggggggggggggggggggggg   gg',
    '                    ggggggggggggggggg gggg ggggg',
    '                   ggggggg gggggggggggggggg ggg         aaa',
    '                 gg     gggggggggggggggggggggg   aaaaaaaaaaa aaa',
    '                 gg gggggg gg gggggggggggggg  aa aaaaa  a aaaaaaaaaa',
    '                 ggggggggggggggggggggggggg   aa aa a   aaaaaaaaaaaaaaaa',
    '               ggggggggggggg gggggggggg ggggggggggggggggg   aaaaaaaaaaaaa',
    '             ggggggggggggg gggggggggggggggg  a aaaaa  gg   aaaaaaaaaaaaaaa',
    '             gggggggggggggggggggggggggggggg  aaaaaaa gg    aaaaaaaaaaaaaaa',
    '            gggg g ggggggggggggggggggg  gg  aaaaaaaa gg     aaa aaaaaaaaa',
    '           ggg gg  ggggggggggggg gggggggg    a    a gg       aa aaaaaaaaa',
    ' gggggg    g ggggggggggggggggggggggggggggggggggggggggggggggggaaa aa aaaaggg          gggggg',
    'gggggg gggggggg                        aaaaaaaa               aaaaaaaaa               gggggg',
    'gg    ggggggggg                       aaaaaaaaaa                 aaaa              aaaa   gg',
    '     gggggggg gggg gggggggggggggggggggaaaaaaaaaaaaa  aaaaaaaaaaaaaaa aaaaaaaaaaaaaaaaaaa',
    '     gggggggggggg gggg  gggggg  gggggaaaaaaaaaaaaaa aaaaaaaa aaaaaaaaaaaaaaaaaaaa aaaa',
    '    gggg    gggg  ggggggggg  gggggg  aaaa  aaaaaaa  aaaaaaa aaaaaaaaaaa aaaaaaaaaaaaa',
    'gg  ggg     gggggggggggggggggggggggggaaaaaaaaa aaaaaaaaaaaaaaaaaaaa aaaaaaaaaaaa aaaaa    gg',
    'gggggg                                                                                gggggg',
]
