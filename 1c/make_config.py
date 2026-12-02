"""Собирает выгрузку конфигурации 1С (XML, формат 2.20 платформы 8.3) из описаний ниже и модулей в 1c/src.

Конфигурация «Испытания сетевого оборудования»:
  Справочник.Оборудование            - сетевое оборудование предприятия (учёт ведётся в 1С)
  РегистрСведений.РезультатыИспытаний - итоги прогонов стенда (измерения Оборудование, Дата)
  Константа.КаталогОбмена             - папка exchange проекта
  ОбщийМодуль.ОбменСоСтендом          - выгрузка справочника и загрузка результатов (CSV)
  ОбщиеКоманды ВыгрузитьОборудование, ЗагрузитьРезультаты и подсистема «Испытания»

Идентификаторы объектов вычисляются из имён (uuid5), поэтому выгрузка при каждой сборке одинаковая.
Запуск: python3 1c/make_config.py <папка выгрузки>   (вызывается из 1c/build.sh)
"""
import shutil
import sys
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
NAMESPACE = uuid.UUID("3b1c0f62-7a3e-4f0e-9d6c-1c0de0003c00")
NS = ('xmlns="http://v8.1c.ru/8.3/MDClasses" xmlns:app="http://v8.1c.ru/8.2/managed-application/core" '
      'xmlns:cfg="http://v8.1c.ru/8.1/data/enterprise/current-config" '
      'xmlns:cmi="http://v8.1c.ru/8.2/managed-application/cmi" xmlns:ent="http://v8.1c.ru/8.1/data/enterprise" '
      'xmlns:lf="http://v8.1c.ru/8.2/managed-application/logform" xmlns:style="http://v8.1c.ru/8.1/data/ui/style" '
      'xmlns:sys="http://v8.1c.ru/8.1/data/ui/fonts/system" xmlns:v8="http://v8.1c.ru/8.1/data/core" '
      'xmlns:v8ui="http://v8.1c.ru/8.1/data/ui" xmlns:web="http://v8.1c.ru/8.1/data/ui/colors/web" '
      'xmlns:win="http://v8.1c.ru/8.1/data/ui/colors/windows" xmlns:xen="http://v8.1c.ru/8.3/xcf/enums" '
      'xmlns:xpr="http://v8.1c.ru/8.3/xcf/predef" xmlns:xr="http://v8.1c.ru/8.3/xcf/readable" '
      'xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
      'version="2.20"')


def uid(*parts):
    return str(uuid.uuid5(NAMESPACE, "/".join(parts)))


def syn(text):
    return f"<v8:item><v8:lang>ru</v8:lang><v8:content>{text}</v8:content></v8:item>"


def number(digits, fraction):
    return (f"<v8:Type>xs:decimal</v8:Type><v8:NumberQualifiers><v8:Digits>{digits}</v8:Digits>"
            f"<v8:FractionDigits>{fraction}</v8:FractionDigits><v8:AllowedSign>Nonnegative</v8:AllowedSign>"
            "</v8:NumberQualifiers>")


def string(length):
    return (f"<v8:Type>xs:string</v8:Type><v8:StringQualifiers><v8:Length>{length}</v8:Length>"
            "<v8:AllowedLength>Variable</v8:AllowedLength></v8:StringQualifiers>")


BOOLEAN = "<v8:Type>xs:boolean</v8:Type>"
DATE = ("<v8:Type>xs:dateTime</v8:Type><v8:DateQualifiers><v8:DateFractions>Date</v8:DateFractions>"
        "</v8:DateQualifiers>")
DEVICE_REF = "<v8:Type>cfg:CatalogRef.Оборудование</v8:Type>"


def generated(owner, kinds):
    return "".join(
        f'<xr:GeneratedType name="{kind}.{owner}" category="{category}">'
        f"<xr:TypeId>{uid(owner, kind, 'type')}</xr:TypeId><xr:ValueId>{uid(owner, kind, 'value')}</xr:ValueId>"
        "</xr:GeneratedType>" for kind, category in kinds)


def field(tag, owner, name, title, typ, extra=""):
    return (f'<{tag} uuid="{uid(owner, name)}"><Properties><Name>{name}</Name><Synonym>{syn(title)}</Synonym>'
            f"<Comment/><Type>{typ}</Type>{extra}</Properties></{tag}>")


def write(out, rel, body):
    path = out / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('﻿<?xml version="1.0" encoding="UTF-8"?>\n' + f"<MetaDataObject {NS}>{body}</MetaDataObject>",
                    encoding="utf-8")


def module(out, rel, src_name):
    path = out / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("﻿" + (SRC / src_name).read_text(encoding="utf-8"), encoding="utf-8")


def catalog(out):
    fields = "".join([
        field("Attribute", "Оборудование", "Роль", "Роль", string(30)),
        field("Attribute", "Оборудование", "Модель", "Модель", string(60)),
        field("Attribute", "Оборудование", "IPУправления", "IP-адрес управления", string(15)),
        field("Attribute", "Оборудование", "ИнвентарныйНомер", "Инвентарный номер", string(20)),
    ])
    kinds = [("CatalogObject", "Object"), ("CatalogRef", "Ref"), ("CatalogSelection", "Selection"),
             ("CatalogList", "List"), ("CatalogManager", "Manager")]
    write(out, "Catalogs/Оборудование.xml", f"""<Catalog uuid="{uid('Оборудование')}">
<InternalInfo>{generated('Оборудование', kinds)}</InternalInfo>
<Properties><Name>Оборудование</Name><Synonym>{syn('Сетевое оборудование')}</Synonym><Comment/>
<Hierarchical>false</Hierarchical><CodeLength>20</CodeLength><DescriptionLength>100</DescriptionLength>
<CodeType>String</CodeType><CodeAllowedLength>Variable</CodeAllowedLength><CheckUnique>true</CheckUnique>
<Autonumbering>false</Autonumbering><DefaultPresentation>AsDescription</DefaultPresentation>
<ObjectPresentation>{syn('Устройство')}</ObjectPresentation></Properties>
<ChildObjects>{fields}</ChildObjects></Catalog>""")


def register(out):
    dims = "".join([
        field("Dimension", "РезультатыИспытаний", "Оборудование", "Оборудование", DEVICE_REF),
        field("Dimension", "РезультатыИспытаний", "Дата", "Дата", DATE),
    ])
    res = "".join([
        field("Resource", "РезультатыИспытаний", "Прогон", "Номер прогона", number(10, 0)),
        field("Resource", "РезультатыИспытаний", "Сценариев", "Сценариев", number(10, 0)),
        field("Resource", "РезультатыИспытаний", "Пройдено", "Пройдено", number(10, 0)),
        field("Resource", "РезультатыИспытаний", "Провалено", "Провалено", number(10, 0)),
        field("Resource", "РезультатыИспытаний", "Ошибок", "Ошибок", number(10, 0)),
        field("Resource", "РезультатыИспытаний", "Итог", "Итог", string(30)),
    ])
    kinds = [("InformationRegisterRecord", "Record"), ("InformationRegisterManager", "Manager"),
             ("InformationRegisterSelection", "Selection"), ("InformationRegisterList", "List"),
             ("InformationRegisterRecordSet", "RecordSet"), ("InformationRegisterRecordKey", "RecordKey"),
             ("InformationRegisterRecordManager", "RecordManager")]
    write(out, "InformationRegisters/РезультатыИспытаний.xml", f"""<InformationRegister uuid="{uid('РезультатыИспытаний')}">
<InternalInfo>{generated('РезультатыИспытаний', kinds)}</InternalInfo>
<Properties><Name>РезультатыИспытаний</Name><Synonym>{syn('Результаты испытаний на стенде')}</Synonym><Comment/>
<InformationRegisterPeriodicity>Nonperiodical</InformationRegisterPeriodicity>
<WriteMode>Independent</WriteMode></Properties>
<ChildObjects>{res}{dims}</ChildObjects></InformationRegister>""")


def constant(out):
    kinds = [("ConstantManager", "Manager"), ("ConstantValueManager", "ValueManager"),
             ("ConstantValueKey", "ValueKey")]
    write(out, "Constants/КаталогОбмена.xml", f"""<Constant uuid="{uid('КаталогОбмена')}">
<InternalInfo>{generated('КаталогОбмена', kinds)}</InternalInfo>
<Properties><Name>КаталогОбмена</Name><Synonym>{syn('Каталог обмена')}</Synonym><Comment/>
<Type>{string(500)}</Type></Properties></Constant>""")


def common_module(out):
    write(out, "CommonModules/ОбменСоСтендом.xml", f"""<CommonModule uuid="{uid('ОбменСоСтендом')}"><Properties>
<Name>ОбменСоСтендом</Name><Synonym>{syn('Обмен с тестовым стендом')}</Synonym><Comment/>
<Global>false</Global><ClientManagedApplication>false</ClientManagedApplication><Server>true</Server>
<ExternalConnection>false</ExternalConnection><ClientOrdinaryApplication>false</ClientOrdinaryApplication>
<ServerCall>true</ServerCall><Privileged>false</Privileged><ReturnValuesReuse>DontUse</ReturnValuesReuse>
</Properties></CommonModule>""")
    module(out, "CommonModules/ОбменСоСтендом/Ext/Module.bsl", "ОбменСоСтендом.bsl")


def command(out, name, title, tip, src):
    write(out, f"CommonCommands/{name}.xml", f"""<CommonCommand uuid="{uid(name)}"><Properties>
<Name>{name}</Name><Synonym>{syn(title)}</Synonym><Comment/>
<Group>ActionsPanelTools</Group><Representation>Auto</Representation><ToolTip>{syn(tip)}</ToolTip>
<IncludeHelpInContents>false</IncludeHelpInContents><CommandParameterType/>
<ParameterUseMode>Single</ParameterUseMode><ModifiesData>true</ModifiesData>
<OnMainServerUnavalableBehavior>Auto</OnMainServerUnavalableBehavior></Properties></CommonCommand>""")
    module(out, f"CommonCommands/{name}/Ext/CommandModule.bsl", src)


def subsystem(out):
    content = "".join(f"<xr:Item>{x}</xr:Item>" for x in (
        "Catalog.Оборудование", "InformationRegister.РезультатыИспытаний",
        "CommonCommand.ВыгрузитьОборудование", "CommonCommand.ЗагрузитьРезультаты"))
    write(out, "Subsystems/Испытания.xml", f"""<Subsystem uuid="{uid('Испытания')}"><Properties>
<Name>Испытания</Name><Synonym>{syn('Испытания оборудования')}</Synonym><Comment/>
<IncludeHelpInContents>true</IncludeHelpInContents><IncludeInCommandInterface>true</IncludeInCommandInterface>
<UseOneCommand>false</UseOneCommand><Explanation/><Picture/><Content>{content}</Content></Properties>
<ChildObjects/></Subsystem>""")


def configuration(out, base):
    text = (base / "Configuration.xml").read_text(encoding="utf-8-sig")
    text = text.replace("<Name>Конфигурация</Name>", "<Name>ИспытанияОборудования</Name>")
    text = text.replace("<Synonym/>", f"<Synonym>{syn('Испытания сетевого оборудования (учебная)')}</Synonym>", 1)
    children = ("<Language>Русский</Language><Subsystem>Испытания</Subsystem>"
                "<CommonModule>ОбменСоСтендом</CommonModule>"
                "<CommonCommand>ВыгрузитьОборудование</CommonCommand><CommonCommand>ЗагрузитьРезультаты</CommonCommand>"
                "<Constant>КаталогОбмена</Constant><Catalog>Оборудование</Catalog>"
                "<InformationRegister>РезультатыИспытаний</InformationRegister>")
    text = text.replace("<Language>Русский</Language>", children)
    (out / "Configuration.xml").write_text("﻿" + text, encoding="utf-8")
    module(out, "Ext/ManagedApplicationModule.bsl", "МодульУправляемогоПриложения.bsl")


def main(out, base):
    out, base = Path(out), Path(base)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    shutil.copytree(base / "Languages", out / "Languages")
    shutil.copy(base / "ConfigDumpInfo.xml", out / "ConfigDumpInfo.xml")
    catalog(out)
    register(out)
    constant(out)
    common_module(out)
    command(out, "ВыгрузитьОборудование", "Выгрузить оборудование на стенд",
            "Записать справочник в spravochnik_oborudovaniya.csv", "КомандаВыгрузитьОборудование.bsl")
    command(out, "ЗагрузитьРезультаты", "Загрузить результаты испытаний",
            "Прочитать rezultaty_ispytaniy.csv в регистр «Результаты испытаний»", "КомандаЗагрузитьРезультаты.bsl")
    subsystem(out)
    configuration(out, base)
    print("выгрузка конфигурации:", out)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
