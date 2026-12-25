//! The property names of `\p` and `\P` as PCRE2 10.42 has them (`utt_names` of
//! `pcre2_ucptables.c`), one list for each of the two kinds of script names and one
//! for all others.

/// Scripts which `scx:` narrows to their extensions (`PT_SCX`).
pub(super) const SCRIPTS_WITH_EXTENSIONS: &str = "\
adlam adlm arab arabic beng bengali bopo bopomofo bugi buginese buhd buhid cakm chakma copt coptic cpmn cprt cypriot cyprominoan cyrillic cyrl deva \
devanagari dogr dogra dupl duployan geor georgian glag glagolitic gong gonm gran grantha greek grek gujarati gujr gunjalagondi gurmukhi guru han hang \
hangul hani hanifirohingya hano hanunoo hira hiragana java javanese kaithi kali kana kannada katakana kayahli khoj khojki khudawadi knda kthi latin \
latn limb limbu lina linb lineara linearb mahajani mahj malayalam mand mandaic mani manichaean masaramgondi mlym modi mong mongolian mult multani \
myanmar mymr nand nandinagari nko nkoo oldpermic olduyghur oriya orya ougr perm phag phagspa phlp psalterpahlavi qaac rohg sharada shrd sind sinh \
sinhala sogd sogdian sylo sylotinagri syrc syriac tagalog tagb tagbanwa taile takr takri tale tamil taml telu telugu tglg thaa thaana tirh tirhuta \
yezi yezidi yi yiii";

/// Other scripts (`PT_SC`).
pub(super) const SCRIPTS: &str = "\
aghb ahom anatolianhieroglyphs armenian armi armn avestan avst bali balinese bamu bamum bass bassavah batak batk bhaiksuki bhks brah brahmi brai \
braille canadianaboriginal cans cari carian caucasianalbanian cham cher cherokee chorasmian chrs common cuneiform deseret diak divesakuru dsrt egyp \
egyptianhieroglyphs elba elbasan elym elymaic ethi ethiopic goth gothic hatr hatran hebr hebrew hluw hmng hmnp hung imperialaramaic inherited \
inscriptionalpahlavi inscriptionalparthian ital khar kharoshthi khitansmallscript khmer khmr kits lana lao laoo lepc lepcha lisu lyci lycian lydi \
lydian maka makasar marc marchen medefaidrin medf meeteimayek mend mendekikakui merc mero meroiticcursive meroitichieroglyphs miao mro mroo mtei \
nabataean narb nbat newa newtailue nshu nushu nyiakengpuachuehmong ogam ogham olchiki olck oldhungarian olditalic oldnortharabian oldpersian \
oldsogdian oldsoutharabian oldturkic orkh osage osge osma osmanya pahawhhmong palm palmyrene pauc paucinhau phli phnx phoenician plrd prti qaai rejang \
rjng runic runr samaritan samr sarb saur saurashtra sgnw shavian shaw sidd siddham signwriting sogo sora sorasompeng soyo soyombo sund sundanese \
taitham taiviet talu tang tangsa tangut tavt tfng thai tibetan tibt tifinagh tnsa toto ugar ugaritic unknown vai vaii vith vithkuqi wancho wara \
warangciti wcho xpeo xsux zanabazarsquare zanb zinh zyyy zzzz";

pub(super) const OTHERS: &str = "\
ahex alpha alphabetic any ascii asciihexdigit bidial bidian bidib bidibn bidic bidicontrol bidics bidien bidies bidiet bidifsi bidil bidilre bidilri \
bidilro bidim bidimirrored bidinsm bidion bidipdf bidipdi bidir bidirle bidirli bidirlo bidis bidiws c cased caseignorable cc cf changeswhencasefolded \
changeswhencasemapped changeswhenlowercased changeswhentitlecased changeswhenuppercased ci cn co cs cwcf cwcm cwl cwt cwu dash \
defaultignorablecodepoint dep deprecated di dia diacritic ebase ecomp emod emoji emojicomponent emojimodifier emojimodifierbase emojipresentation \
epres ext extendedpictographic extender extpict graphemebase graphemeextend graphemelink grbase grext grlink hex hexdigit idc idcontinue ideo \
ideographic ids idsb idsbinaryoperator idst idstart idstrinaryoperator joinc joincontrol l l& lc ll lm lo loe logicalorderexception lower lowercase lt \
lu m math mc me mn n nchar nd nl no noncharactercodepoint p patsyn patternsyntax patternwhitespace patws pc pcm pd pe pf pi po \
prependedconcatenationmark ps qmark quotationmark radical regionalindicator ri s sc sd sentenceterminal sk sm so softdotted space sterm term \
terminalpunctuation uideo unifiedideograph upper uppercase variationselector vs whitespace wspace xan xidc xidcontinue xids xidstart xps xsp xuc xwd z \
zl zp zs";
